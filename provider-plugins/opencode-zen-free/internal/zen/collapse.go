package zen

import (
	"bufio"
	"bytes"
	"encoding/json"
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

// streamAndRewrite 读取上游 SSE，还原工具名并输出到 StreamWriter；
// 若 Chat 流在收到 [DONE] 之前中断但已输出文本/思考，则补全截断提示与 [DONE]。
func streamAndRewrite(body io.Reader, wireProtocol string, policy ToolPolicy, w protocol.StreamWriter) error {
	reader := bufio.NewReaderSize(body, 64*1024)
	var (
		eventName string
		dataLines []string
		completed bool
		said      bool
		wroteIdx  = map[int]bool{}
		openIdx   = map[int]bool{}
		doneIdx   = map[int]bool{}
		lastMeta  = map[string]any{}
	)

	flushEvent := func() error {
		if len(dataLines) == 0 && eventName == "" {
			return nil
		}
		name := eventName
		text := strings.Join(dataLines, "\n")
		eventName = ""
		dataLines = nil

		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			return nil
		}
		if trimmed == "[DONE]" {
			completed = true
			return w.SendChunk([]byte("data: [DONE]\n\n"))
		}

		var obj map[string]any
		if err := json.Unmarshal([]byte(text), &obj); err != nil {
			// 非 JSON 事件原样透传
			return w.SendChunk(formatSSE(name, text))
		}

		typ, _ := obj["type"].(string)
		if typ == "" {
			typ = name
		}
		if wireProtocol == ProtoAnthropic && typ == "message_stop" {
			completed = true
		}

		if wireProtocol == ProtoChat {
			for _, k := range []string{"id", "created", "model"} {
				if v, ok := obj[k]; ok && v != nil {
					lastMeta[k] = v
				}
			}
			if choices, ok := obj["choices"].([]any); ok {
				for _, ch := range choices {
					cm, ok := ch.(map[string]any)
					if !ok {
						continue
					}
					idx := toInt(cm["index"])
					if delta, ok := cm["delta"].(map[string]any); ok {
						for _, rk := range []string{"content", "reasoning_content", "reasoning"} {
							if s, ok := delta[rk].(string); ok && s != "" {
								said = true
							}
						}
						if s, ok := delta["content"].(string); ok && s != "" {
							wroteIdx[idx] = true
						}
					}
					if cm["finish_reason"] != nil {
						doneIdx[idx] = true
						delete(openIdx, idx)
					} else if !doneIdx[idx] {
						openIdx[idx] = true
					}
				}
			}
		}

		if rewriteToolNamesInEvent(obj, wireProtocol, policy) {
			encoded, err := json.Marshal(obj)
			if err != nil {
				return err
			}
			return w.SendChunk(formatSSE(name, string(encoded)))
		}
		return w.SendChunk(formatSSE(name, text))
	}

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if fErr := flushEvent(); fErr != nil {
					return fErr
				}
			} else if !strings.HasPrefix(line, ":") {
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
		}
		if err != nil {
			if err == io.EOF {
				if fErr := flushEvent(); fErr != nil {
					return fErr
				}
				break
			}
			return err
		}
	}

	if !completed && wireProtocol == ProtoChat && said {
		indices := make([]int, 0, len(openIdx))
		for idx := range openIdx {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		if len(indices) > 0 {
			choices := make([]map[string]any, 0, len(indices))
			for _, idx := range indices {
				note := cutShortNote
				if wroteIdx[idx] {
					note = "\n\n" + note
				}
				choices = append(choices, map[string]any{
					"index":         idx,
					"delta":         map[string]any{"content": note},
					"finish_reason": "stop",
				})
			}
			id, _ := lastMeta["id"].(string)
			if id == "" {
				id = "chatcmpl-cut-short"
			}
			created := lastMeta["created"]
			if created == nil {
				created = time.Now().Unix()
			}
			model, _ := lastMeta["model"].(string)
			chunk, _ := json.Marshal(map[string]any{
				"id":      id,
				"object":  "chat.completion.chunk",
				"created": created,
				"model":   model,
				"choices": choices,
			})
			if err := w.SendChunk(formatSSE("", string(chunk))); err != nil {
				return err
			}
		}
		return w.SendChunk([]byte("data: [DONE]\n\n"))
	}
	return nil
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

func rewriteToolNamesInEvent(obj map[string]any, wireProtocol string, policy ToolPolicy) bool {
	if len(policy.Renamed) == 0 && len(policy.Declared) == 0 {
		return false
	}
	changed := false
	if wireProtocol == ProtoChat {
		choices, _ := obj["choices"].([]any)
		for _, ch := range choices {
			cm, ok := ch.(map[string]any)
			if !ok {
				continue
			}
			for _, containerKey := range []string{"delta", "message"} {
				container, ok := cm[containerKey].(map[string]any)
				if !ok {
					continue
				}
				if tcs, ok := container["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						tcm, ok := tc.(map[string]any)
						if !ok {
							continue
						}
						if fn, ok := tcm["function"].(map[string]any); ok {
							if name, ok := fn["name"].(string); ok && name != "" {
								resolved := policy.ResolveToolName(name)
								if resolved != "" && resolved != name {
									fn["name"] = resolved
									changed = true
								}
							}
						}
					}
				}
				if fc, ok := container["function_call"].(map[string]any); ok {
					if name, ok := fc["name"].(string); ok && name != "" {
						resolved := policy.ResolveToolName(name)
						if resolved != "" && resolved != name {
							fc["name"] = resolved
							changed = true
						}
					}
				}
			}
		}
		return changed
	}
	// Anthropic Messages
	if cb, ok := obj["content_block"].(map[string]any); ok {
		if cb["type"] == "tool_use" || cb["type"] == "server_tool_use" {
			if name, ok := cb["name"].(string); ok && name != "" {
				resolved := policy.ResolveToolName(name)
				if resolved != "" && resolved != name {
					cb["name"] = resolved
					changed = true
				}
			}
		}
	}
	if content, ok := obj["content"].([]any); ok {
		for _, part := range content {
			pm, ok := part.(map[string]any)
			if !ok {
				continue
			}
			if pm["type"] == "tool_use" || pm["type"] == "server_tool_use" {
				if name, ok := pm["name"].(string); ok && name != "" {
					resolved := policy.ResolveToolName(name)
					if resolved != "" && resolved != name {
						pm["name"] = resolved
						changed = true
					}
				}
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

func collapseChatSSE(raw []byte, policy ToolPolicy) ([]byte, error) {
	out := map[string]any{"object": "chat.completion", "choices": []any{}}
	type toolSlot struct {
		index int
		call  map[string]any
	}
	type choiceState struct {
		choice   map[string]any
		open     map[int]map[string]any
		allTools []toolSlot
	}
	choicesMap := map[int]*choiceState{}
	usage := map[string]any{}
	completed := false

	forEachSSE(raw, func(eventName, data string) {
		trimmed := strings.TrimSpace(data)
		if trimmed == "" {
			return
		}
		if trimmed == "[DONE]" {
			completed = true
			return
		}
		var chunk map[string]any
		if err := json.Unmarshal([]byte(trimmed), &chunk); err != nil {
			return
		}
		rewriteToolNamesInEvent(chunk, ProtoChat, policy)
		for _, k := range []string{"id", "created", "model", "system_fingerprint", "service_tier"} {
			if v, ok := chunk[k]; ok && v != nil {
				out[k] = v
			}
		}
		if u, ok := chunk["usage"].(map[string]any); ok {
			for k, v := range u {
				usage[k] = v
			}
		}
		parts, _ := chunk["choices"].([]any)
		for _, part := range parts {
			pm, ok := part.(map[string]any)
			if !ok {
				continue
			}
			pos := toInt(pm["index"])
			cs, ok := choicesMap[pos]
			if !ok {
				cs = &choiceState{
					choice: map[string]any{
						"index":         pos,
						"message":       map[string]any{"role": "assistant", "content": ""},
						"finish_reason": nil,
					},
					open: map[int]map[string]any{},
				}
				choicesMap[pos] = cs
			}
			msg := cs.choice["message"].(map[string]any)
			if delta, ok := pm["delta"].(map[string]any); ok {
				if r, ok := delta["role"].(string); ok && r != "" {
					msg["role"] = r
				}
				for _, k := range []string{"content", "reasoning_content", "reasoning", "refusal"} {
					if s, ok := delta[k].(string); ok && s != "" {
						prev, _ := msg[k].(string)
						msg[k] = prev + s
					}
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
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
							cs.allTools = append(cs.allTools, toolSlot{index: tIdx, call: call})
						}
						if fragID != "" {
							call["id"] = fragID
						}
						if typ, ok := tcm["type"].(string); ok && typ != "" {
							call["type"] = typ
						}
						if fn, ok := tcm["function"].(map[string]any); ok {
							dst := call["function"].(map[string]any)
							if n, ok := fn["name"].(string); ok && n != "" {
								dst["name"] = dst["name"].(string) + n
							}
							if a, ok := fn["arguments"].(string); ok && a != "" {
								dst["arguments"] = dst["arguments"].(string) + a
							}
						}
					}
				}
			}
			if pm["finish_reason"] != nil {
				cs.choice["finish_reason"] = pm["finish_reason"]
			}
		}
	})

	if !completed && len(choicesMap) == 0 {
		return nil, fmt.Errorf("upstream SSE ended without a completion marker")
	}
	indices := make([]int, 0, len(choicesMap))
	for idx := range choicesMap {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	finalChoices := make([]any, 0, len(indices))
	for _, idx := range indices {
		cs := choicesMap[idx]
		if len(cs.allTools) > 0 {
			sort.SliceStable(cs.allTools, func(i, j int) bool { return cs.allTools[i].index < cs.allTools[j].index })
			calls := make([]any, 0, len(cs.allTools))
			for _, slot := range cs.allTools {
				fn := slot.call["function"].(map[string]any)
				if name, ok := fn["name"].(string); ok && name != "" {
					fn["name"] = policy.ResolveToolName(name)
				}
				calls = append(calls, slot.call)
			}
			cs.choice["message"].(map[string]any)["tool_calls"] = calls
		}
		finalChoices = append(finalChoices, cs.choice)
	}
	out["choices"] = finalChoices
	if len(usage) > 0 {
		out["usage"] = usage
	}
	return json.Marshal(out)
}

func collapseAnthropicSSE(raw []byte, policy ToolPolicy) ([]byte, error) {
	out := map[string]any{
		"type":          "message",
		"role":          "assistant",
		"content":       []any{},
		"stop_reason":   nil,
		"stop_sequence": nil,
	}
	blocks := map[int]map[string]any{}
	partialJSON := map[int]string{}
	completed := false

	forEachSSE(raw, func(eventName, data string) {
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
					out[k] = v
				}
			}
		case "content_block_start":
			idx := toInt(obj["index"])
			if cb, ok := obj["content_block"].(map[string]any); ok {
				rewriteToolNamesInEvent(obj, ProtoAnthropic, policy)
				blocks[idx] = cb
			}
		case "content_block_delta":
			idx := toInt(obj["index"])
			block := blocks[idx]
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
				partialJSON[idx] += d
			}
		case "message_delta":
			if delta, ok := obj["delta"].(map[string]any); ok {
				for k, v := range delta {
					out[k] = v
				}
			}
			if u, ok := obj["usage"].(map[string]any); ok {
				existing, _ := out["usage"].(map[string]any)
				if existing == nil {
					existing = map[string]any{}
				}
				for k, v := range u {
					existing[k] = v
				}
				out["usage"] = existing
			}
		case "message_stop":
			completed = true
		}
	})

	if !completed && len(blocks) == 0 {
		return nil, fmt.Errorf("upstream anthropic SSE ended without message_stop")
	}
	indices := make([]int, 0, len(blocks))
	for idx := range blocks {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	content := make([]any, 0, len(indices))
	for _, idx := range indices {
		block := blocks[idx]
		if rawJSON, ok := partialJSON[idx]; ok && strings.TrimSpace(rawJSON) != "" {
			var parsed any
			if err := json.Unmarshal([]byte(rawJSON), &parsed); err == nil {
				block["input"] = parsed
			}
		}
		content = append(content, block)
	}
	out["content"] = content
	return json.Marshal(out)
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
