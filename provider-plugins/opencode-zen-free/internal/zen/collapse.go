package zen

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/protocol"
)

const (
	maxSSEBytes  = 32 * 1024 * 1024
	cutShortNote = "(The reply was cut short: Zen closed the stream before it finished. Ask again to go on.)"
)

type streamRewriteState struct {
	wireProtocol string
	policy       ToolPolicy
	writer       protocol.StreamWriter

	eventName string
	dataLines []string
	completed bool
	said      bool
	wroteIdx  map[int]bool
	openIdx   map[int]bool
	doneIdx   map[int]bool
	lastMeta  map[string]any
}

func newStreamRewriteState(wireProtocol string, policy ToolPolicy, w protocol.StreamWriter) *streamRewriteState {
	return &streamRewriteState{
		wireProtocol: wireProtocol,
		policy:       policy,
		writer:       w,
		wroteIdx:     map[int]bool{},
		openIdx:      map[int]bool{},
		doneIdx:      map[int]bool{},
		lastMeta:     map[string]any{},
	}
}

func (s *streamRewriteState) consumeLine(rawLine string) error {
	line := strings.TrimRight(rawLine, "\r\n")
	if line == "" {
		return s.flushEvent()
	}
	if strings.HasPrefix(line, ":") {
		return nil
	}
	field, content, found := strings.Cut(line, ":")
	if found && strings.HasPrefix(content, " ") {
		content = content[1:]
	}
	switch field {
	case "event":
		s.eventName = content
	case "data":
		s.dataLines = append(s.dataLines, content)
	}
	return nil
}

func (s *streamRewriteState) trackChatChunk(obj map[string]any) {
	for _, k := range []string{"id", "created", "model"} {
		if v, ok := obj[k]; ok && v != nil {
			s.lastMeta[k] = v
		}
	}
	choices, ok := obj["choices"].([]any)
	if !ok {
		return
	}
	for _, ch := range choices {
		cm, ok := ch.(map[string]any)
		if !ok {
			continue
		}
		s.trackChatChoice(cm)
	}
}

func (s *streamRewriteState) trackChatChoice(cm map[string]any) {
	idx := toInt(cm["index"])
	if delta, ok := cm["delta"].(map[string]any); ok {
		for _, rk := range []string{"content", "reasoning_content", "reasoning"} {
			if text, ok := delta[rk].(string); ok && text != "" {
				s.said = true
			}
		}
		if text, ok := delta["content"].(string); ok && text != "" {
			s.wroteIdx[idx] = true
		}
	}
	if cm["finish_reason"] != nil {
		s.doneIdx[idx] = true
		delete(s.openIdx, idx)
		return
	}
	if !s.doneIdx[idx] {
		s.openIdx[idx] = true
	}
}

func (s *streamRewriteState) flushEvent() error {
	if len(s.dataLines) == 0 && s.eventName == "" {
		return nil
	}
	name := s.eventName
	text := strings.Join(s.dataLines, "\n")
	s.eventName = ""
	s.dataLines = nil

	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil
	}
	if trimmed == "[DONE]" {
		s.completed = true
		return s.writer.SendChunk([]byte("data: [DONE]\n\n"))
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		// 非 JSON 事件原样透传
		return s.writer.SendChunk(formatSSE(name, text))
	}

	typ, _ := obj["type"].(string)
	if typ == "" {
		typ = name
	}
	if s.wireProtocol == ProtoAnthropic && typ == "message_stop" {
		s.completed = true
	}
	if s.wireProtocol == ProtoChat {
		s.trackChatChunk(obj)
	}
	if rewriteToolNamesInEvent(obj, s.wireProtocol, s.policy) {
		encoded, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		return s.writer.SendChunk(formatSSE(name, string(encoded)))
	}
	return s.writer.SendChunk(formatSSE(name, text))
}

func (s *streamRewriteState) emitCutShortIfNeeded() error {
	if s.completed || s.wireProtocol != ProtoChat || !s.said {
		return nil
	}
	indices := make([]int, 0, len(s.openIdx))
	for idx := range s.openIdx {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	if len(indices) > 0 {
		if err := s.sendCutShortChunk(indices); err != nil {
			return err
		}
	}
	return s.writer.SendChunk([]byte("data: [DONE]\n\n"))
}

func (s *streamRewriteState) sendCutShortChunk(indices []int) error {
	choices := make([]map[string]any, 0, len(indices))
	for _, idx := range indices {
		note := cutShortNote
		if s.wroteIdx[idx] {
			note = "\n\n" + note
		}
		choices = append(choices, map[string]any{
			"index":         idx,
			"delta":         map[string]any{"content": note},
			"finish_reason": "stop",
		})
	}
	id, _ := s.lastMeta["id"].(string)
	if id == "" {
		id = "chatcmpl-cut-short"
	}
	created := s.lastMeta["created"]
	if created == nil {
		created = time.Now().Unix()
	}
	model, _ := s.lastMeta["model"].(string)
	chunk, _ := json.Marshal(map[string]any{
		"id":      id,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": choices,
	})
	return s.writer.SendChunk(formatSSE("", string(chunk)))
}

// streamAndRewrite 读取上游 SSE，还原工具名并输出到 StreamWriter；
// 若 Chat 流在收到 [DONE] 之前中断但已输出文本/思考，则补全截断提示与 [DONE]。
func streamAndRewrite(body io.Reader, wireProtocol string, policy ToolPolicy, w protocol.StreamWriter) error {
	reader := bufio.NewReaderSize(body, 64*1024)
	state := newStreamRewriteState(wireProtocol, policy, w)

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if cErr := state.consumeLine(line); cErr != nil {
				return cErr
			}
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			if fErr := state.flushEvent(); fErr != nil {
				return fErr
			}
			break
		}
		return err
	}
	return state.emitCutShortIfNeeded()
}

func formatSSE(eventName string, data string) []byte {
	var b bytes.Buffer
	if eventName != "" {
		b.WriteString("event: ")
		b.WriteString(eventName)
		b.WriteByte('\n')
	}
	b.WriteString("data: ")
	b.WriteString(data)
	b.WriteString("\n\n")
	return b.Bytes()
}

func rewriteNamedMap(target map[string]any, policy ToolPolicy) bool {
	name, ok := target["name"].(string)
	if !ok || name == "" {
		return false
	}
	resolved := policy.ResolveToolName(name)
	if resolved == "" || resolved == name {
		return false
	}
	target["name"] = resolved
	return true
}

func rewriteChatContainerTools(container map[string]any, policy ToolPolicy) bool {
	changed := false
	if tcs, ok := container["tool_calls"].([]any); ok {
		for _, tc := range tcs {
			tcm, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			if fn, ok := tcm["function"].(map[string]any); ok && rewriteNamedMap(fn, policy) {
				changed = true
			}
		}
	}
	if fc, ok := container["function_call"].(map[string]any); ok && rewriteNamedMap(fc, policy) {
		changed = true
	}
	return changed
}

func rewriteChatToolNames(obj map[string]any, policy ToolPolicy) bool {
	choices, _ := obj["choices"].([]any)
	changed := false
	for _, ch := range choices {
		cm, ok := ch.(map[string]any)
		if !ok {
			continue
		}
		for _, containerKey := range []string{"delta", "message"} {
			container, ok := cm[containerKey].(map[string]any)
			if ok && rewriteChatContainerTools(container, policy) {
				changed = true
			}
		}
	}
	return changed
}

func rewriteAnthropicToolUseBlock(block map[string]any, policy ToolPolicy) bool {
	if block["type"] != "tool_use" && block["type"] != "server_tool_use" {
		return false
	}
	return rewriteNamedMap(block, policy)
}

func rewriteToolNamesInEvent(obj map[string]any, wireProtocol string, policy ToolPolicy) bool {
	if len(policy.Renamed) == 0 && len(policy.Declared) == 0 {
		return false
	}
	if wireProtocol == ProtoChat {
		return rewriteChatToolNames(obj, policy)
	}
	changed := false
	if cb, ok := obj["content_block"].(map[string]any); ok && rewriteAnthropicToolUseBlock(cb, policy) {
		changed = true
	}
	if content, ok := obj["content"].([]any); ok {
		for _, part := range content {
			if pm, ok := part.(map[string]any); ok && rewriteAnthropicToolUseBlock(pm, policy) {
				changed = true
			}
		}
	}
	return changed
}

// collapseSSEToJSON 把上游强制流式的 SSE 响应聚合成标准非流式 JSON 响应。
func collapseSSEToJSON(body io.Reader, wireProtocol string, policy ToolPolicy) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxSSEBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSSEBytes {
		return nil, fmt.Errorf("upstream SSE exceeds 32 MiB buffer limit")
	}
	if wireProtocol == ProtoAnthropic {
		return collapseAnthropicSSE(raw, policy)
	}
	return collapseChatSSE(raw, policy)
}

type chatToolSlot struct {
	index int
	call  map[string]any
}

type chatChoiceState struct {
	choice   map[string]any
	open     map[int]map[string]any
	allTools []chatToolSlot
}

type chatCollapseState struct {
	policy     ToolPolicy
	out        map[string]any
	choicesMap map[int]*chatChoiceState
	usage      map[string]any
	completed  bool
}

func newChatCollapseState(policy ToolPolicy) *chatCollapseState {
	return &chatCollapseState{
		policy:     policy,
		out:        map[string]any{"object": "chat.completion", "choices": []any{}},
		choicesMap: map[int]*chatChoiceState{},
		usage:      map[string]any{},
	}
}

func (s *chatCollapseState) choiceFor(pos int) *chatChoiceState {
	if cs, ok := s.choicesMap[pos]; ok {
		return cs
	}
	cs := &chatChoiceState{
		choice: map[string]any{
			"index":         pos,
			"message":       map[string]any{"role": "assistant", "content": ""},
			"finish_reason": nil,
		},
		open: map[int]map[string]any{},
	}
	s.choicesMap[pos] = cs
	return cs
}

func mergeChatToolCallDeltas(cs *chatChoiceState, tcs []any) {
	for _, tc := range tcs {
		tcm, ok := tc.(map[string]any)
		if !ok {
			continue
		}
		tIdx := toInt(tcm["index"])
		fragID, _ := tcm["id"].(string)
		call := cs.open[tIdx]
		if call == nil || (fragID != "" && call["id"] != nil && call["id"] != "" && call["id"] != fragID) {
			call = map[string]any{
				"type":     "function",
				"function": map[string]any{"name": "", "arguments": ""},
			}
			cs.open[tIdx] = call
			cs.allTools = append(cs.allTools, chatToolSlot{index: tIdx, call: call})
		}
		if fragID != "" {
			call["id"] = fragID
		}
		if typ, ok := tcm["type"].(string); ok && typ != "" {
			call["type"] = typ
		}
		fn, ok := tcm["function"].(map[string]any)
		if !ok {
			continue
		}
		dst := call["function"].(map[string]any)
		if n, ok := fn["name"].(string); ok && n != "" {
			dst["name"] = dst["name"].(string) + n
		}
		if a, ok := fn["arguments"].(string); ok && a != "" {
			dst["arguments"] = dst["arguments"].(string) + a
		}
	}
}

func applyChatChoiceDelta(cs *chatChoiceState, delta map[string]any) {
	msg := cs.choice["message"].(map[string]any)
	if r, ok := delta["role"].(string); ok && r != "" {
		msg["role"] = r
	}
	for _, k := range []string{"content", "reasoning_content", "reasoning", "refusal"} {
		if text, ok := delta[k].(string); ok && text != "" {
			prev, _ := msg[k].(string)
			msg[k] = prev + text
		}
	}
	if tcs, ok := delta["tool_calls"].([]any); ok {
		mergeChatToolCallDeltas(cs, tcs)
	}
}

func (s *chatCollapseState) consumeData(data string) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return
	}
	if trimmed == "[DONE]" {
		s.completed = true
		return
	}
	var chunk map[string]any
	if err := json.Unmarshal([]byte(trimmed), &chunk); err != nil {
		return
	}
	rewriteToolNamesInEvent(chunk, ProtoChat, s.policy)
	for _, k := range []string{"id", "created", "model", "system_fingerprint", "service_tier"} {
		if v, ok := chunk[k]; ok && v != nil {
			s.out[k] = v
		}
	}
	if u, ok := chunk["usage"].(map[string]any); ok {
		for k, v := range u {
			s.usage[k] = v
		}
	}
	parts, _ := chunk["choices"].([]any)
	for _, part := range parts {
		pm, ok := part.(map[string]any)
		if !ok {
			continue
		}
		cs := s.choiceFor(toInt(pm["index"]))
		if delta, ok := pm["delta"].(map[string]any); ok {
			applyChatChoiceDelta(cs, delta)
		}
		if pm["finish_reason"] != nil {
			cs.choice["finish_reason"] = pm["finish_reason"]
		}
	}
}

func (s *chatCollapseState) finalize() ([]byte, error) {
	if !s.completed && len(s.choicesMap) == 0 {
		return nil, fmt.Errorf("upstream SSE ended without a completion marker")
	}
	indices := make([]int, 0, len(s.choicesMap))
	for idx := range s.choicesMap {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	finalChoices := make([]any, 0, len(indices))
	for _, idx := range indices {
		cs := s.choicesMap[idx]
		if len(cs.allTools) > 0 {
			sort.SliceStable(cs.allTools, func(i, j int) bool { return cs.allTools[i].index < cs.allTools[j].index })
			calls := make([]any, 0, len(cs.allTools))
			for _, slot := range cs.allTools {
				fn := slot.call["function"].(map[string]any)
				if name, ok := fn["name"].(string); ok && name != "" {
					fn["name"] = s.policy.ResolveToolName(name)
				}
				calls = append(calls, slot.call)
			}
			cs.choice["message"].(map[string]any)["tool_calls"] = calls
		}
		finalChoices = append(finalChoices, cs.choice)
	}
	s.out["choices"] = finalChoices
	if len(s.usage) > 0 {
		s.out["usage"] = s.usage
	}
	return json.Marshal(s.out)
}

func collapseChatSSE(raw []byte, policy ToolPolicy) ([]byte, error) {
	state := newChatCollapseState(policy)
	forEachSSE(raw, func(_ string, data string) {
		state.consumeData(data)
	})
	return state.finalize()
}

type anthropicCollapseState struct {
	policy      ToolPolicy
	out         map[string]any
	blocks      map[int]map[string]any
	partialJSON map[int]string
	completed   bool
}

func newAnthropicCollapseState(policy ToolPolicy) *anthropicCollapseState {
	return &anthropicCollapseState{
		policy: policy,
		out: map[string]any{
			"type":          "message",
			"role":          "assistant",
			"content":       []any{},
			"stop_reason":   nil,
			"stop_sequence": nil,
		},
		blocks:      map[int]map[string]any{},
		partialJSON: map[int]string{},
	}
}

func (s *anthropicCollapseState) applyBlockDelta(obj map[string]any) {
	idx := toInt(obj["index"])
	block := s.blocks[idx]
	delta, _ := obj["delta"].(map[string]any)
	if block == nil || delta == nil {
		return
	}
	switch delta["type"] {
	case "text_delta":
		prev, _ := block["text"].(string)
		d, _ := delta["text"].(string)
		block["text"] = prev + d
	case "thinking_delta":
		prev, _ := block["thinking"].(string)
		d, _ := delta["thinking"].(string)
		block["thinking"] = prev + d
	case "signature_delta":
		prev, _ := block["signature"].(string)
		d, _ := delta["signature"].(string)
		block["signature"] = prev + d
	case "input_json_delta":
		d, _ := delta["partial_json"].(string)
		s.partialJSON[idx] += d
	}
}

func (s *anthropicCollapseState) applyMessageDelta(obj map[string]any) {
	if delta, ok := obj["delta"].(map[string]any); ok {
		for k, v := range delta {
			s.out[k] = v
		}
	}
	u, ok := obj["usage"].(map[string]any)
	if !ok {
		return
	}
	existing, _ := s.out["usage"].(map[string]any)
	if existing == nil {
		existing = map[string]any{}
	}
	for k, v := range u {
		existing[k] = v
	}
	s.out["usage"] = existing
}

func (s *anthropicCollapseState) consumeEvent(eventName, data string) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return
	}
	typ, _ := obj["type"].(string)
	if typ == "" {
		typ = eventName
	}
	switch typ {
	case "message_start":
		if msg, ok := obj["message"].(map[string]any); ok {
			for k, v := range msg {
				s.out[k] = v
			}
		}
	case "content_block_start":
		if cb, ok := obj["content_block"].(map[string]any); ok {
			rewriteToolNamesInEvent(obj, ProtoAnthropic, s.policy)
			s.blocks[toInt(obj["index"])] = cb
		}
	case "content_block_delta":
		s.applyBlockDelta(obj)
	case "message_delta":
		s.applyMessageDelta(obj)
	case "message_stop":
		s.completed = true
	}
}

func (s *anthropicCollapseState) finalize() ([]byte, error) {
	if !s.completed && len(s.blocks) == 0 {
		return nil, fmt.Errorf("upstream anthropic SSE ended without message_stop")
	}
	indices := make([]int, 0, len(s.blocks))
	for idx := range s.blocks {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	content := make([]any, 0, len(indices))
	for _, idx := range indices {
		block := s.blocks[idx]
		if rawJSON, ok := s.partialJSON[idx]; ok && strings.TrimSpace(rawJSON) != "" {
			var parsed any
			if err := json.Unmarshal([]byte(rawJSON), &parsed); err == nil {
				block["input"] = parsed
			}
		}
		content = append(content, block)
	}
	s.out["content"] = content
	return json.Marshal(s.out)
}

func collapseAnthropicSSE(raw []byte, policy ToolPolicy) ([]byte, error) {
	state := newAnthropicCollapseState(policy)
	forEachSSE(raw, state.consumeEvent)
	return state.finalize()
}

func forEachSSE(raw []byte, fn func(eventName, data string)) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), maxSSEBytes)
	var eventName string
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 && eventName == "" {
			return
		}
		fn(eventName, strings.Join(dataLines, "\n"))
		eventName = ""
		dataLines = nil
	}
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, content, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(content, " ") {
			content = content[1:]
		}
		switch field {
		case "event":
			eventName = content
		case "data":
			dataLines = append(dataLines, content)
		}
	}
	flush()
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}
