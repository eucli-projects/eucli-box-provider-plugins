package openai

import (
	"encoding/json"
	"fmt"
	"strings"
)

type chatCompletionsRequest struct {
	Model           string          `json:"model"`
	Messages        []chatMessage   `json:"messages"`
	Tools           []chatTool      `json:"tools,omitempty"`
	ToolChoice      json.RawMessage `json:"tool_choice,omitempty"`
	ReasoningEffort string          `json:"reasoning_effort,omitempty"`
	Stream          bool            `json:"stream,omitempty"`
	Extra           map[string]any  `json:"-"`
}

type chatMessage struct {
	Role             string          `json:"role"`
	Content          json.RawMessage `json:"content"`
	ToolCallID       string          `json:"tool_call_id,omitempty"`
	ToolCalls        []chatToolCall  `json:"tool_calls,omitempty"`
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	Reasoning        json.RawMessage `json:"reasoning,omitempty"`
}

type chatToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type chatTool struct {
	Type     string `json:"type"`
	Function *struct {
		Name        string `json:"name"`
		Description string `json:"description,omitempty"`
		Parameters  any    `json:"parameters,omitempty"`
		Strict      *bool  `json:"strict,omitempty"`
	} `json:"function,omitempty"`
}

// translateChatCompletionsToResponses 将 OpenAI Chat Completions 请求转换为
// OpenAI 官方 Sign in with ChatGPT 要求的 /v1/responses 载荷。
// 强制 store=false、stream=true，并剥离订阅直连通道不支持的采样与上限字段。
func translateChatCompletionsToResponses(rawBody []byte, fallbackModel string) ([]byte, string, error) {
	var req chatCompletionsRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return nil, "", fmt.Errorf("解析 Chat Completions 请求失败: %w", err)
	}
	model := firstNonEmpty(req.Model, fallbackModel)
	if model == "" {
		return nil, "", fmt.Errorf("请求缺少模型标识")
	}

	instructions, inputItems, err := convertChatMessages(req.Messages)
	if err != nil {
		return nil, "", err
	}

	out := map[string]any{
		"model":   model,
		"input":   inputItems,
		"store":   false,
		"stream":  true,
		"include": []string{"reasoning.encrypted_content"},
	}
	if instructions != "" {
		out["instructions"] = instructions
	}
	if effort := mapReasoningEffort(req.ReasoningEffort); effort != "" {
		out["reasoning"] = map[string]any{
			"effort":  effort,
			"summary": "auto",
		}
	}
	if tools := convertChatTools(req.Tools); len(tools) > 0 {
		out["tools"] = tools
		if choice := convertChatToolChoice(req.ToolChoice); choice != nil {
			out["tool_choice"] = choice
		}
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, "", fmt.Errorf("编码 Responses API 请求失败: %w", err)
	}
	return encoded, model, nil
}

func convertChatMessages(messages []chatMessage) (string, []any, error) {
	var instructionParts []string
	items := make([]any, 0, len(messages))

	for _, msg := range messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		switch role {
		case "system", "developer":
			if text := extractPlainText(msg.Content); text != "" {
				instructionParts = append(instructionParts, text)
			}
		case "user":
			parts, err := convertUserContent(msg.Content)
			if err != nil {
				return "", nil, err
			}
			if len(parts) > 0 {
				items = append(items, map[string]any{
					"type":    "message",
					"role":    "user",
					"content": parts,
				})
			}
		case "assistant":
			items = append(items, convertAssistantMessage(msg)...)
		case "tool":
			callID := strings.TrimSpace(msg.ToolCallID)
			if callID == "" {
				continue
			}
			items = append(items, map[string]any{
				"type":    "function_call_output",
				"call_id": callID,
				"output":  extractPlainText(msg.Content),
			})
		}
	}
	return strings.Join(instructionParts, "\n\n"), items, nil
}

func convertAssistantMessage(msg chatMessage) []any {
	out := make([]any, 0, 2+len(msg.ToolCalls))
	if enc := extractEncryptedReasoning(msg.Reasoning); enc != "" {
		reasoningItem := map[string]any{
			"type":              "reasoning",
			"encrypted_content": enc,
			"summary":           []any{},
		}
		if summary := strings.TrimSpace(msg.ReasoningContent); summary != "" {
			reasoningItem["summary"] = []map[string]any{
				{"type": "summary_text", "text": summary},
			}
		}
		out = append(out, reasoningItem)
	}
	if text := extractPlainText(msg.Content); text != "" {
		out = append(out, map[string]any{
			"type": "message",
			"role": "assistant",
			"content": []map[string]any{
				{"type": "output_text", "text": text},
			},
		})
	}
	for _, tc := range msg.ToolCalls {
		name := strings.TrimSpace(tc.Function.Name)
		if name == "" {
			continue
		}
		callID := strings.TrimSpace(tc.ID)
		if callID == "" {
			callID = "call_" + randomHex(6)
		}
		args := tc.Function.Arguments
		if strings.TrimSpace(args) == "" {
			args = "{}"
		}
		out = append(out, map[string]any{
			"type":      "function_call",
			"call_id":   callID,
			"name":      name,
			"arguments": args,
		})
	}
	return out
}

func extractEncryptedReasoning(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var obj struct {
		EncryptedContent string `json:"encrypted_content"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	return strings.TrimSpace(obj.EncryptedContent)
}

func convertUserContent(raw json.RawMessage) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if text == "" {
			return nil, nil
		}
		return []map[string]any{{"type": "input_text", "text": text}}, nil
	}
	var rawParts []map[string]any
	if err := json.Unmarshal(raw, &rawParts); err != nil {
		return nil, fmt.Errorf("解析用户消息内容失败: %w", err)
	}
	parts := make([]map[string]any, 0, len(rawParts))
	for _, part := range rawParts {
		if converted := convertUserContentPart(part); converted != nil {
			parts = append(parts, converted)
		}
	}
	return parts, nil
}

func convertUserContentPart(part map[string]any) map[string]any {
	switch strings.ToLower(strOf(part["type"])) {
	case "text", "input_text":
		text, _ := part["text"].(string)
		if text == "" {
			return nil
		}
		return map[string]any{"type": "input_text", "text": text}
	case "image_url":
		urlStr, detail := extractImageURL(part["image_url"])
		if urlStr == "" {
			return nil
		}
		item := map[string]any{"type": "input_image", "image_url": urlStr}
		if detail != "" {
			item["detail"] = detail
		}
		return item
	case "input_image":
		urlStr := strOf(part["image_url"])
		if urlStr == "" {
			return nil
		}
		item := map[string]any{"type": "input_image", "image_url": urlStr}
		if detail := strOf(part["detail"]); detail != "" {
			item["detail"] = detail
		}
		return item
	default:
		return nil
	}
}

func extractImageURL(raw any) (string, string) {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v), ""
	case map[string]any:
		return strOf(v["url"]), strOf(v["detail"])
	default:
		return "", ""
	}
}

func extractPlainText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var rawParts []map[string]any
	if json.Unmarshal(raw, &rawParts) != nil {
		return ""
	}
	var sb strings.Builder
	for _, p := range rawParts {
		if t, ok := p["text"].(string); ok {
			sb.WriteString(t)
		}
	}
	return sb.String()
}

func convertChatTools(tools []chatTool) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		if t.Function == nil {
			continue
		}
		name := strings.TrimSpace(t.Function.Name)
		if name == "" {
			continue
		}
		entry := map[string]any{
			"type": "function",
			"name": name,
		}
		if desc := strings.TrimSpace(t.Function.Description); desc != "" {
			entry["description"] = desc
		}
		if t.Function.Parameters != nil {
			entry["parameters"] = t.Function.Parameters
		}
		if t.Function.Strict != nil {
			entry["strict"] = *t.Function.Strict
		}
		out = append(out, entry)
	}
	return out
}

func convertChatToolChoice(raw json.RawMessage) any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var strChoice string
	if json.Unmarshal(raw, &strChoice) == nil {
		switch strings.ToLower(strings.TrimSpace(strChoice)) {
		case "auto", "none", "required":
			return strings.ToLower(strings.TrimSpace(strChoice))
		default:
			return nil
		}
	}
	var obj struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Function *struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	name := strings.TrimSpace(obj.Name)
	if name == "" && obj.Function != nil {
		name = strings.TrimSpace(obj.Function.Name)
	}
	if name == "" {
		return nil
	}
	return map[string]any{
		"type": "function",
		"name": name,
	}
}

func mapReasoningEffort(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "medium", "high", "xhigh", "minimal", "none":
		return strings.ToLower(strings.TrimSpace(raw))
	case "max":
		return "xhigh"
	default:
		return ""
	}
}
