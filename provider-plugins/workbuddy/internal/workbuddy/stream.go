package workbuddy

import (
	"bufio"
	"bytes"
	"encoding/json"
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
			container, ok := cm[key].(map[string]any)
			if !ok {
				continue
			}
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
			if tcs, ok := container["tool_calls"].([]any); ok {
				for _, tc := range tcs {
					if tcm, ok := tc.(map[string]any); ok {
						if id := strOf(tcm["id"]); id != "" && !t.seenIDs[id] {
							t.seenIDs[id] = true
							t.toolIDs = append(t.toolIDs, id)
						}
					}
				}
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

// relayStream 透传上游 SSE 帧并同步采集 extra_fields 思考签名。
func relayStream(body io.Reader, tap *extraTap, w protocol.StreamWriter) error {
	defer tap.Finish()
	reader := bufio.NewReaderSize(body, 64*1024)
	var eventLines []string
	var dataLines []string

	flush := func() error {
		if len(eventLines) == 0 {
			return nil
		}
		rawEvent := strings.Join(eventLines, "\n") + "\n\n"
		if tap != nil && len(dataLines) > 0 {
			joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
			if joined != "" && joined != "[DONE]" {
				var obj map[string]any
				if json.Unmarshal([]byte(joined), &obj) == nil {
					tap.ReadChunk(obj)
				}
			}
		}
		eventLines = nil
		dataLines = nil
		return w.SendChunk([]byte(rawEvent))
	}

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if fErr := flush(); fErr != nil {
					return fErr
				}
			} else {
				eventLines = append(eventLines, trimmed)
				if !strings.HasPrefix(trimmed, ":") {
					field, content, found := strings.Cut(trimmed, ":")
					if found && strings.HasPrefix(content, " ") {
						content = content[1:]
					}
					if field == "data" {
						dataLines = append(dataLines, content)
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return flush()
			}
			return err
		}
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

func collapseChatSSE(raw []byte, tap *extraTap) ([]byte, error) {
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

	forEachSSE(raw, func(_ string, data string) {
		trimmed := strings.TrimSpace(data)
		if trimmed == "" || trimmed == "[DONE]" {
			return
		}
		var chunk map[string]any
		if json.Unmarshal([]byte(trimmed), &chunk) != nil {
			return
		}
		tap.ReadChunk(chunk)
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
				if r := strOf(delta["role"]); r != "" {
					msg["role"] = r
				}
				for _, k := range []string{"content", "reasoning_content", "reasoning", "refusal"} {
					if s := strOf(delta[k]); s != "" {
						msg[k] = strOf(msg[k]) + s
					}
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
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
							cs.allTools = append(cs.allTools, toolSlot{index: tIdx, call: call})
						}
						if fragID != "" {
							call["id"] = fragID
						}
						if typ := strOf(tcm["type"]); typ != "" {
							call["type"] = typ
						}
						if fn, ok := tcm["function"].(map[string]any); ok {
							dst := call["function"].(map[string]any)
							if n := strOf(fn["name"]); n != "" {
								dst["name"] = strOf(dst["name"]) + n
							}
							if a := strOf(fn["arguments"]); a != "" {
								dst["arguments"] = strOf(dst["arguments"]) + a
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

func collapseAnthropicSSE(raw []byte) ([]byte, error) {
	out := map[string]any{
		"type":          "message",
		"role":          "assistant",
		"content":       []any{},
		"stop_reason":   nil,
		"stop_sequence": nil,
	}
	blocks := map[int]map[string]any{}
	partialJSON := map[int]string{}

	forEachSSE(raw, func(eventName, data string) {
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
					out[k] = v
				}
			}
		case "content_block_start":
			idx := toInt(obj["index"])
			if cb, ok := obj["content_block"].(map[string]any); ok {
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
				block["text"] = strOf(block["text"]) + strOf(delta["text"])
			case "thinking_delta":
				block["thinking"] = strOf(block["thinking"]) + strOf(delta["thinking"])
			case "signature_delta":
				block["signature"] = strOf(block["signature"]) + strOf(delta["signature"])
			case "input_json_delta":
				partialJSON[idx] += strOf(delta["partial_json"])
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
		}
	})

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
			if json.Unmarshal([]byte(rawJSON), &parsed) == nil {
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
