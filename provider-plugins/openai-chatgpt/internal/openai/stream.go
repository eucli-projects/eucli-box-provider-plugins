package openai

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	sseScannerInitialBuf = 64 * 1024
	sseScannerMaxBuf     = 8 * 1024 * 1024
)

type responsesUsage struct {
	InputTokens        *int `json:"input_tokens"`
	OutputTokens       *int `json:"output_tokens"`
	TotalTokens        *int `json:"total_tokens"`
	InputTokensDetails *struct {
		CachedTokens *int `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

type chatUsage struct {
	PromptTokens        *int               `json:"prompt_tokens,omitempty"`
	CompletionTokens    *int               `json:"completion_tokens,omitempty"`
	TotalTokens         *int               `json:"total_tokens,omitempty"`
	PromptTokensDetails *chatPromptDetails `json:"prompt_tokens_details,omitempty"`
}

type chatPromptDetails struct {
	CachedTokens *int `json:"cached_tokens,omitempty"`
}

type toolCallSlot struct {
	index     int
	callID    string
	name      string
	arguments strings.Builder
}

type responsesStreamTranslator struct {
	model         string
	responseID    string
	created       int64
	hasToolCalls  bool
	nextToolIndex int
	toolByItemID  map[string]*toolCallSlot
	toolByOutIdx  map[int]*toolCallSlot
	toolOrder     []*toolCallSlot
	content       strings.Builder
	reasoning     strings.Builder
	encrypted     string
	usage         *chatUsage
	streamErr     string
	streamErrCode string
	finished      bool

	emitChunk func(payload any) error
}

func newResponsesStreamTranslator(model string, now time.Time, emitChunk func(payload any) error) *responsesStreamTranslator {
	return &responsesStreamTranslator{
		model:        model,
		created:      now.Unix(),
		toolByItemID: map[string]*toolCallSlot{},
		toolByOutIdx: map[int]*toolCallSlot{},
		emitChunk:    emitChunk,
	}
}

func (t *responsesStreamTranslator) ensureID() string {
	if t.responseID == "" {
		t.responseID = "chatcmpl_" + randomHex(12)
	}
	return t.responseID
}

func (t *responsesStreamTranslator) emitDelta(delta map[string]any, finishReason *string) error {
	if t.emitChunk == nil {
		return nil
	}
	choice := map[string]any{
		"index":         0,
		"delta":         delta,
		"finish_reason": finishReason,
	}
	return t.emitChunk(map[string]any{
		"id":      t.ensureID(),
		"object":  "chat.completion.chunk",
		"created": t.created,
		"model":   t.model,
		"choices": []any{choice},
	})
}

func (t *responsesStreamTranslator) emitUsageChunk(usage *chatUsage) error {
	if t.emitChunk == nil || usage == nil {
		return nil
	}
	return t.emitChunk(map[string]any{
		"id":      t.ensureID(),
		"object":  "chat.completion.chunk",
		"created": t.created,
		"model":   t.model,
		"choices": []any{},
		"usage":   usage,
	})
}

func (t *responsesStreamTranslator) emitStreamError(code string, msg string) error {
	t.streamErr = firstNonEmpty(msg, "OpenAI 响应流异常中止")
	t.streamErrCode = strings.TrimSpace(code)
	if t.emitChunk == nil {
		return nil
	}
	return t.emitChunk(map[string]any{
		"error": map[string]any{
			"message": t.streamErr,
			"type":    firstNonEmpty(t.streamErrCode, "upstream_error"),
			"code":    t.streamErrCode,
		},
	})
}

func (t *responsesStreamTranslator) handleEvent(eventName string, data string) error {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" || trimmed == "[DONE]" {
		return nil
	}
	payload, ok := decodeJSONObject(trimmed)
	if !ok {
		return nil
	}
	evtType := firstNonEmpty(strOf(payload["type"]), strings.TrimSpace(eventName))
	switch evtType {
	case "response.created", "response.in_progress":
		t.captureResponseMeta(payload)
		return nil
	case "response.output_text.delta":
		return t.handleTextDelta(payload)
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		return t.handleReasoningDelta(payload)
	case "response.output_item.added":
		return t.handleOutputItemAdded(payload)
	case "response.function_call_arguments.delta":
		return t.handleFunctionArgsDelta(payload)
	case "response.output_item.done":
		return t.handleOutputItemDone(payload)
	case "response.completed":
		return t.handleCompleted(payload)
	case "response.failed":
		return t.handleFailed(payload)
	case "response.incomplete":
		return t.handleIncomplete(payload)
	case "error":
		return t.handleErrorEvent(payload)
	default:
		return nil
	}
}

func (t *responsesStreamTranslator) captureResponseMeta(payload map[string]any) {
	respObj, ok := payload["response"].(map[string]any)
	if !ok {
		return
	}
	if id := strOf(respObj["id"]); id != "" {
		t.responseID = id
	}
	if model := strOf(respObj["model"]); model != "" {
		t.model = model
	}
}

func (t *responsesStreamTranslator) handleTextDelta(payload map[string]any) error {
	delta, _ := payload["delta"].(string)
	if delta == "" {
		return nil
	}
	t.content.WriteString(delta)
	return t.emitDelta(map[string]any{"content": delta}, nil)
}

func (t *responsesStreamTranslator) handleReasoningDelta(payload map[string]any) error {
	delta, _ := payload["delta"].(string)
	if delta == "" {
		return nil
	}
	t.reasoning.WriteString(delta)
	return t.emitDelta(map[string]any{"reasoning_content": delta}, nil)
}

func (t *responsesStreamTranslator) handleOutputItemAdded(payload map[string]any) error {
	item, ok := payload["item"].(map[string]any)
	if !ok || strOf(item["type"]) != "function_call" {
		return nil
	}
	slot := t.ensureToolSlot(strOf(item["id"]), intOf(payload["output_index"]), strOf(item["call_id"]), strOf(item["name"]))
	t.hasToolCalls = true
	return t.emitDelta(map[string]any{
		"tool_calls": []map[string]any{
			{
				"index": slot.index,
				"id":    slot.callID,
				"type":  "function",
				"function": map[string]any{
					"name":      slot.name,
					"arguments": "",
				},
			},
		},
	}, nil)
}

func (t *responsesStreamTranslator) handleFunctionArgsDelta(payload map[string]any) error {
	delta, _ := payload["delta"].(string)
	if delta == "" {
		return nil
	}
	slot := t.ensureToolSlot(strOf(payload["item_id"]), intOf(payload["output_index"]), "", "")
	slot.arguments.WriteString(delta)
	t.hasToolCalls = true
	return t.emitDelta(map[string]any{
		"tool_calls": []map[string]any{
			{
				"index": slot.index,
				"function": map[string]any{
					"arguments": delta,
				},
			},
		},
	}, nil)
}

func (t *responsesStreamTranslator) handleOutputItemDone(payload map[string]any) error {
	item, ok := payload["item"].(map[string]any)
	if !ok {
		return nil
	}
	switch strOf(item["type"]) {
	case "reasoning":
		if enc := strOf(item["encrypted_content"]); enc != "" {
			t.encrypted = enc
			return t.emitDelta(map[string]any{
				"reasoning": map[string]any{"encrypted_content": enc},
			}, nil)
		}
	case "function_call":
		slot := t.ensureToolSlot(strOf(item["id"]), intOf(payload["output_index"]), strOf(item["call_id"]), strOf(item["name"]))
		if args, ok := item["arguments"].(string); ok && args != "" && slot.arguments.Len() == 0 {
			slot.arguments.WriteString(args)
			t.hasToolCalls = true
			return t.emitDelta(map[string]any{
				"tool_calls": []map[string]any{
					{
						"index": slot.index,
						"id":    slot.callID,
						"type":  "function",
						"function": map[string]any{
							"name":      slot.name,
							"arguments": args,
						},
					},
				},
			}, nil)
		}
	}
	return nil
}

func (t *responsesStreamTranslator) handleCompleted(payload map[string]any) error {
	t.captureResponseMeta(payload)
	if respObj, ok := payload["response"].(map[string]any); ok {
		t.usage = convertResponsesUsage(respObj["usage"])
	}
	reason := "stop"
	if t.hasToolCalls {
		reason = "tool_calls"
	}
	t.finished = true
	if err := t.emitDelta(map[string]any{}, &reason); err != nil {
		return err
	}
	return t.emitUsageChunk(t.usage)
}

func (t *responsesStreamTranslator) handleFailed(payload map[string]any) error {
	code, msg := "", ""
	if respObj, ok := payload["response"].(map[string]any); ok {
		if errObj, ok := respObj["error"].(map[string]any); ok {
			code = firstNonEmpty(strOf(errObj["code"]), strOf(errObj["type"]))
			msg = strOf(errObj["message"])
		}
	}
	return t.emitStreamError(code, friendlyStreamErrorMessage(code, msg))
}

func (t *responsesStreamTranslator) handleIncomplete(payload map[string]any) error {
	reason := ""
	if respObj, ok := payload["response"].(map[string]any); ok {
		if inc, ok := respObj["incomplete_details"].(map[string]any); ok {
			reason = strOf(inc["reason"])
		}
	}
	if reason == "max_output_tokens" {
		finish := "length"
		t.finished = true
		return t.emitDelta(map[string]any{}, &finish)
	}
	msg := "OpenAI 响应未完成"
	if reason != "" {
		msg = fmt.Sprintf("OpenAI 响应提前终止 (%s)", reason)
	}
	return t.emitStreamError(reason, msg)
}

func (t *responsesStreamTranslator) handleErrorEvent(payload map[string]any) error {
	code := firstNonEmpty(strOf(payload["code"]), strOf(payload["type"]))
	msg := strOf(payload["message"])
	if errObj, ok := payload["error"].(map[string]any); ok {
		code = firstNonEmpty(strOf(errObj["code"]), strOf(errObj["type"]), code)
		msg = firstNonEmpty(strOf(errObj["message"]), msg)
	}
	return t.emitStreamError(code, friendlyStreamErrorMessage(code, msg))
}

func (t *responsesStreamTranslator) ensureToolSlot(itemID string, outIdx int, callID string, name string) *toolCallSlot {
	var slot *toolCallSlot
	if itemID != "" {
		slot = t.toolByItemID[itemID]
	}
	if slot == nil && outIdx >= 0 {
		slot = t.toolByOutIdx[outIdx]
	}
	if slot == nil {
		slot = &toolCallSlot{index: t.nextToolIndex}
		t.nextToolIndex++
		t.toolOrder = append(t.toolOrder, slot)
	}
	if itemID != "" {
		t.toolByItemID[itemID] = slot
	}
	if outIdx >= 0 {
		t.toolByOutIdx[outIdx] = slot
	}
	if callID != "" {
		slot.callID = callID
	}
	if slot.callID == "" {
		slot.callID = firstNonEmpty(itemID, fmt.Sprintf("call_%d", slot.index))
	}
	if name != "" {
		slot.name = name
	}
	return slot
}

func (t *responsesStreamTranslator) buildCompleteJSON() ([]byte, error) {
	if t.streamErr != "" {
		return nil, fmt.Errorf("%s", t.streamErr)
	}
	msg := map[string]any{
		"role":    "assistant",
		"content": t.content.String(),
	}
	if t.reasoning.Len() > 0 {
		msg["reasoning_content"] = t.reasoning.String()
	}
	if t.encrypted != "" {
		msg["reasoning"] = map[string]any{"encrypted_content": t.encrypted}
	}
	finishReason := "stop"
	if len(t.toolOrder) > 0 {
		calls := make([]map[string]any, 0, len(t.toolOrder))
		for _, slot := range t.toolOrder {
			if slot.name == "" {
				continue
			}
			calls = append(calls, map[string]any{
				"id":   slot.callID,
				"type": "function",
				"function": map[string]any{
					"name":      slot.name,
					"arguments": slot.arguments.String(),
				},
			})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
			finishReason = "tool_calls"
		}
	}
	payload := map[string]any{
		"id":      t.ensureID(),
		"object":  "chat.completion",
		"created": t.created,
		"model":   t.model,
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       msg,
				"finish_reason": finishReason,
			},
		},
	}
	if t.usage != nil {
		payload["usage"] = t.usage
	}
	return json.Marshal(payload)
}

func convertResponsesUsage(raw any) *chatUsage {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var ru responsesUsage
	if json.Unmarshal(b, &ru) != nil {
		return nil
	}
	if ru.InputTokens == nil && ru.OutputTokens == nil && ru.TotalTokens == nil {
		return nil
	}
	cu := &chatUsage{
		PromptTokens:     ru.InputTokens,
		CompletionTokens: ru.OutputTokens,
		TotalTokens:      ru.TotalTokens,
	}
	if ru.InputTokensDetails != nil && ru.InputTokensDetails.CachedTokens != nil {
		cu.PromptTokensDetails = &chatPromptDetails{
			CachedTokens: ru.InputTokensDetails.CachedTokens,
		}
	}
	return cu
}

func friendlyStreamErrorMessage(code string, msg string) string {
	switch strings.TrimSpace(code) {
	case "subscription_sharing_usage_limit_exceeded":
		return "ChatGPT 订阅外部应用额度已达上限：请在 ChatGPT 账户设置中调整限额，或在供应商账号列表中手动切换其他已登录账号。"
	case "subscription_sharing_user_not_eligible":
		return "当前 ChatGPT 账号暂无权使用官方订阅接入，请检查套餐资格或手动切换其他账号。"
	case "subscription_sharing_invalid_user":
		return "当前 ChatGPT 账号登录状态已失效，请重新登录该账号或手动切换其他账号。"
	default:
		if strings.TrimSpace(msg) != "" {
			return strings.TrimSpace(msg)
		}
		if strings.TrimSpace(code) != "" {
			return "OpenAI 流式响应异常 (" + strings.TrimSpace(code) + ")"
		}
		return "OpenAI 流式响应异常中止"
	}
}

func consumeSSE(r io.Reader, handle func(eventName string, data string) error) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, sseScannerInitialBuf), sseScannerMaxBuf)
	var eventName string
	var dataLines []string

	flush := func() error {
		if len(dataLines) == 0 {
			eventName = ""
			return nil
		}
		err := handle(eventName, strings.Join(dataLines, "\n"))
		eventName = ""
		dataLines = dataLines[:0]
		return err
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "event:"); ok {
			eventName = strings.TrimSpace(after)
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimPrefix(after, " "))
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return flush()
}

func relayResponsesAsChatSSE(body io.Reader, model string, now time.Time, w protocol.StreamWriter) error {
	emit := func(payload any) error {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		frame := append([]byte("data: "), b...)
		frame = append(frame, '\n', '\n')
		return w.SendChunk(frame)
	}
	translator := newResponsesStreamTranslator(model, now, emit)
	if err := consumeSSE(body, translator.handleEvent); err != nil {
		return err
	}
	if translator.streamErr != "" {
		return nil
	}
	if !translator.finished {
		reason := "stop"
		if translator.hasToolCalls {
			reason = "tool_calls"
		}
		if err := translator.emitDelta(map[string]any{}, &reason); err != nil {
			return err
		}
	}
	return w.SendChunk([]byte("data: [DONE]\n\n"))
}

func collapseResponsesToChatJSON(body io.Reader, model string, now time.Time) ([]byte, error) {
	translator := newResponsesStreamTranslator(model, now, nil)
	if err := consumeSSE(body, translator.handleEvent); err != nil {
		return nil, err
	}
	return translator.buildCompleteJSON()
}

func decodeJSONObject(raw string) (map[string]any, bool) {
	var obj map[string]any
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return nil, false
	}
	return obj, true
}

func intOf(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
	}
	return -1
}
