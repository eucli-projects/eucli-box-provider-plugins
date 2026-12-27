package workbuddy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

const maxSSEBytes = 32 * 1024 * 1024

type extraTap struct {
	store     *extraStore
	scope     string
	extra     map[string]any
	reasoning strings.Builder
	text      strings.Builder
	toolIDs   []string
	seenIDs   map[string]bool
}

func newExtraTap(store *extraStore, scope string) *extraTap {
	if store == nil || scope == "" {
		return nil
	}
	return &extraTap{store: store, scope: scope, seenIDs: map[string]bool{}}
}

func (t *extraTap) readContainer(container map[string]any) {
	if ef, ok := container["extra_fields"].(map[string]any); ok {
		t.extra = mergeExtraFields(t.extra, ef)
	}
	if rc := strOf(container["reasoning_content"]); rc != "" {
		t.reasoning.WriteString(rc)
	} else if r := strOf(container["reasoning"]); r != "" {
		t.reasoning.WriteString(r)
	}
	if content := strOf(container["content"]); content != "" {
		t.text.WriteString(content)
	}
	tcs, ok := container["tool_calls"].([]any)
	if !ok {
		return
	}
	for _, tc := range tcs {
		tcm, ok := tc.(map[string]any)
		if !ok {
			continue
		}
		if id := strOf(tcm["id"]); id != "" && !t.seenIDs[id] {
			t.seenIDs[id] = true
			t.toolIDs = append(t.toolIDs, id)
		}
	}
}

func (t *extraTap) ReadChunk(chunk map[string]any) {
	if t == nil {
		return
	}
	choices, _ := chunk["choices"].([]any)
	for _, raw := range choices {
		cm, ok := raw.(map[string]any)
		if !ok || toInt(cm["index"]) != 0 {
			continue
		}
		for _, key := range []string{"delta", "message"} {
			if container, ok := cm[key].(map[string]any); ok {
				t.readContainer(container)
			}
		}
	}
}

func (t *extraTap) Finish() {
	if t == nil || len(t.extra) == 0 {
		return
	}
	t.store.Keep(t.scope, t.extra, t.toolIDs, t.text.String(), t.reasoning.String())
}

type streamRelayState struct {
	tap        *extraTap
	writer     protocol.StreamWriter
	eventLines []string
	dataLines  []string
}

func (s *streamRelayState) consumeLine(rawLine string) error {
	trimmed := strings.TrimRight(rawLine, "\r\n")
	if trimmed == "" {
		return s.flush()
	}
	s.eventLines = append(s.eventLines, trimmed)
	if strings.HasPrefix(trimmed, ":") {
		return nil
	}
	field, content, found := strings.Cut(trimmed, ":")
	if found && strings.HasPrefix(content, " ") {
		content = content[1:]
	}
	if field == "data" {
		s.dataLines = append(s.dataLines, content)
	}
	return nil
}

func (s *streamRelayState) flush() error {
	if len(s.eventLines) == 0 {
		return nil
	}
	rawEvent := strings.Join(s.eventLines, "\n") + "\n\n"
	if s.tap != nil && len(s.dataLines) > 0 {
		joined := strings.TrimSpace(strings.Join(s.dataLines, "\n"))
		if joined != "" && joined != "[DONE]" {
			var obj map[string]any
			if json.Unmarshal([]byte(joined), &obj) == nil {
				s.tap.ReadChunk(obj)
			}
		}
	}
	s.eventLines = nil
	s.dataLines = nil
	return s.writer.SendChunk([]byte(rawEvent))
}

// relayStream 透传上游 SSE 帧并同步采集 extra_fields 思考签名。
func relayStream(body io.Reader, tap *extraTap, w protocol.StreamWriter) error {
	defer tap.Finish()
	reader := bufio.NewReaderSize(body, 64*1024)
	state := &streamRelayState{tap: tap, writer: w}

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
			return state.flush()
		}
		return err
	}
}

// collapseSSE 将 WorkBuddy 强制流式的响应聚合成标准 JSON（支持 OpenAI Chat Completions 与 Anthropic Messages）。
func collapseSSE(body io.Reader, nativeMessages bool, tap *extraTap) ([]byte, error) {
	defer tap.Finish()
	raw, err := io.ReadAll(io.LimitReader(body, maxSSEBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSSEBytes {
		return nil, fmt.Errorf("upstream SSE exceeds 32 MiB limit")
	}
	if nativeMessages {
		return collapseAnthropicSSE(raw)
	}
	return collapseChatSSE(raw, tap)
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
	tap        *extraTap
	out        map[string]any
	choicesMap map[int]*chatChoiceState
	usage      map[string]any
}

func newChatCollapseState(tap *extraTap) *chatCollapseState {
	return &chatCollapseState{
		tap:        tap,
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
		fragID := strOf(tcm["id"])
		call := cs.open[tIdx]
		if call == nil || (fragID != "" && strOf(call["id"]) != "" && strOf(call["id"]) != fragID) {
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
		if typ := strOf(tcm["type"]); typ != "" {
			call["type"] = typ
		}
		fn, ok := tcm["function"].(map[string]any)
		if !ok {
			continue
		}
		dst := call["function"].(map[string]any)
		if n := strOf(fn["name"]); n != "" {
			dst["name"] = strOf(dst["name"]) + n
		}
		if a := strOf(fn["arguments"]); a != "" {
			dst["arguments"] = strOf(dst["arguments"]) + a
		}
	}
}

func applyChatChoiceDelta(cs *chatChoiceState, delta map[string]any) {
	msg := cs.choice["message"].(map[string]any)
	if r := strOf(delta["role"]); r != "" {
		msg["role"] = r
	}
	for _, k := range []string{"content", "reasoning_content", "reasoning", "refusal"} {
		if text := strOf(delta[k]); text != "" {
			msg[k] = strOf(msg[k]) + text
		}
	}
	if tcs, ok := delta["tool_calls"].([]any); ok {
		mergeChatToolCallDeltas(cs, tcs)
	}
}

func (s *chatCollapseState) consumeData(data string) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" || trimmed == "[DONE]" {
		return
	}
	var chunk map[string]any
	if json.Unmarshal([]byte(trimmed), &chunk) != nil {
		return
	}
	s.tap.ReadChunk(chunk)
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

func collapseChatSSE(raw []byte, tap *extraTap) ([]byte, error) {
	state := newChatCollapseState(tap)
	forEachSSE(raw, func(_ string, data string) {
		state.consumeData(data)
	})
	return state.finalize()
}

type anthropicCollapseState struct {
	out         map[string]any
	blocks      map[int]map[string]any
	partialJSON map[int]string
}

func newAnthropicCollapseState() *anthropicCollapseState {
	return &anthropicCollapseState{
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
		block["text"] = strOf(block["text"]) + strOf(delta["text"])
	case "thinking_delta":
		block["thinking"] = strOf(block["thinking"]) + strOf(delta["thinking"])
	case "signature_delta":
		block["signature"] = strOf(block["signature"]) + strOf(delta["signature"])
	case "input_json_delta":
		s.partialJSON[idx] += strOf(delta["partial_json"])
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
	if json.Unmarshal([]byte(trimmed), &obj) != nil {
		return
	}
	typ := firstNonEmpty(strOf(obj["type"]), eventName)
	switch typ {
	case "message_start":
		if msg, ok := obj["message"].(map[string]any); ok {
			for k, v := range msg {
				s.out[k] = v
			}
		}
	case "content_block_start":
		if cb, ok := obj["content_block"].(map[string]any); ok {
			s.blocks[toInt(obj["index"])] = cb
		}
	case "content_block_delta":
		s.applyBlockDelta(obj)
	case "message_delta":
		s.applyMessageDelta(obj)
	}
}

func (s *anthropicCollapseState) finalize() ([]byte, error) {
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
			if json.Unmarshal([]byte(rawJSON), &parsed) == nil {
				block["input"] = parsed
			}
		}
		content = append(content, block)
	}
	s.out["content"] = content
	return json.Marshal(s.out)
}

func collapseAnthropicSSE(raw []byte) ([]byte, error) {
	state := newAnthropicCollapseState()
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
