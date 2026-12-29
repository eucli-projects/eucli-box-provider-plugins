package openai

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	streamCopyChunkSize  = 32 * 1024
	sseScannerInitialBuf = 64 * 1024
	sseScannerMaxBuf     = 8 * 1024 * 1024
)

// siwcDroppedFields 是 OpenAI Sign in with ChatGPT 公共 /v1/responses 通道拒绝的参数。
// 插件不做任何协议改写，仅在直通前剔除官方订阅明确拒绝的少数参数并确保 store=false、stream=true。
var siwcDroppedFields = []string{
	"background",
	"conversation",
	"max_output_tokens",
	"max_tool_calls",
	"metadata",
	"moderation",
	"multi_agent",
	"previous_response_id",
	"prompt",
	"prompt_cache_retention",
	"safety_identifier",
	"temperature",
	"top_logprobs",
	"top_p",
	"truncation",
	"user",
}

// siwcHostedTools 是 OpenAI 订阅直连通道不支持的托管工具类型。
var siwcHostedTools = []string{
	"image_generation",
	"file_search",
	"code_interpreter",
	"computer_use",
	"computer_use_preview",
	"computer",
	"mcp",
	"tool_search",
}

// sanitizeSIWCResponsesRequest 对宿主发来的原生 OpenAI Responses 请求做最小直通净化：
// 原样保留 input、prompt_cache_key、reasoning、include、tools、tool_choice 等原生字段，
// 仅剔除官方订阅直连禁止的参数，并保证 store=false、stream=true；
// 若上游未提供 prompt_cache_key，则按会话开场前缀确定性派生 RFC 4122 UUID 供缓存路由使用。
func sanitizeSIWCResponsesRequest(rawBody []byte, fallbackModel string) ([]byte, string, error) {
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	var body map[string]any
	if err := dec.Decode(&body); err != nil {
		return nil, "", fmt.Errorf("解析 OpenAI Responses 请求失败: %w", err)
	}
	if body == nil {
		return nil, "", fmt.Errorf("OpenAI Responses 请求体不能为空")
	}

	if strOf(body["model"]) == "" && strings.TrimSpace(fallbackModel) != "" {
		body["model"] = strings.TrimSpace(fallbackModel)
	}
	if strOf(body["model"]) == "" {
		return nil, "", fmt.Errorf("请求缺少模型标识")
	}

	for _, key := range siwcDroppedFields {
		delete(body, key)
	}
	body["store"] = false
	body["stream"] = true

	normalizeSIWCInput(body)
	filterSIWCTools(body)

	cacheKey := strings.TrimSpace(strOf(body["prompt_cache_key"]))
	if cacheKey == "" {
		if items, ok := body["input"].([]any); ok {
			cacheKey = deriveSIWCConversationKey(items)
		}
		if cacheKey != "" {
			body["prompt_cache_key"] = cacheKey
		}
	} else {
		body["prompt_cache_key"] = cacheKey
	}

	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, "", fmt.Errorf("编码 OpenAI Responses 请求失败: %w", err)
	}
	return encoded, cacheKey, nil
}

// deriveSIWCConversationKey 在上游未携带 prompt_cache_key 时，按开场前缀（至首条 user 消息）
// 确定性派生跨轮一致的 RFC 4122 UUID，确保多轮对话路由到同一缓存节点。
func deriveSIWCConversationKey(input []any) string {
	h := sha256.New()
	hasUser := false
	for _, entry := range input {
		if encoded, err := json.Marshal(entry); err == nil {
			_, _ = h.Write(encoded)
		}
		if item, ok := entry.(map[string]any); ok && strings.EqualFold(strOf(item["role"]), "user") {
			hasUser = true
			break
		}
	}
	if !hasUser {
		return ""
	}
	var b [16]byte
	copy(b[:], h.Sum(nil))
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	s := hex.EncodeToString(b[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// resolveSIWCSessionHeaders 解析发往 OpenAI 官方订阅通道的 Session-Id / Thread-Id 请求头：
// 优先透传宿主显式发送的规范连字符头（忽略旧版带下划线的 session_id / conversation_id），
// 缺失时统一回退到请求体的 prompt_cache_key，确保 ChatGPT 后端稳定命中同一会话的前缀缓存。
func resolveSIWCSessionHeaders(reqHeaders map[string]string, bodyCacheKey string) (sessionID string, threadID string) {
	for k, v := range reqHeaders {
		cleanVal := sanitizeHeaderValue(v)
		if cleanVal == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "session-id":
			sessionID = cleanVal
		case "thread-id":
			threadID = cleanVal
		}
	}
	fallback := sanitizeHeaderValue(bodyCacheKey)
	if sessionID == "" {
		sessionID = fallback
	}
	if threadID == "" {
		threadID = firstNonEmpty(fallback, sessionID)
	}
	return sessionID, threadID
}

func sanitizeHeaderValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return ""
		}
	}
	return v
}

func normalizeSIWCInput(body map[string]any) {
	var items []any
	switch rawIn := body["input"].(type) {
	case string:
		if rawIn != "" {
			items = []any{map[string]any{
				"type": "message",
				"role": "user",
				"content": []map[string]any{
					{"type": "input_text", "text": rawIn},
				},
			}}
		}
	case []any:
		items = rawIn
	}
	for _, entry := range items {
		item, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if strings.EqualFold(strOf(item["role"]), "system") {
			item["role"] = "developer"
		}
	}
	// 防御性兼容：若上游仍带了顶层 instructions，前置到 input 作为 developer 消息，避免 GPT-6.2/6.3 后置破坏缓存。
	if topInstructions := strOf(body["instructions"]); topInstructions != "" {
		devMsg := map[string]any{
			"type": "message",
			"role": "developer",
			"content": []map[string]any{
				{"type": "input_text", "text": topInstructions},
			},
		}
		items = append([]any{devMsg}, items...)
		delete(body, "instructions")
	}
	if items == nil {
		items = []any{}
	}
	body["input"] = items
}

func filterSIWCTools(body map[string]any) {
	rawTools, ok := body["tools"].([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(rawTools))
	for _, entry := range rawTools {
		toolMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if slices.Contains(siwcHostedTools, strings.ToLower(strOf(toolMap["type"]))) {
			continue
		}
		kept = append(kept, entry)
	}
	if len(kept) == 0 {
		delete(body, "tools")
		delete(body, "tool_choice")
		return
	}
	body["tools"] = kept
}

// relayRawStream 直接将 OpenAI 原生 Responses SSE 字节流零改写透传回宿主。
func relayRawStream(body io.Reader, w protocol.StreamWriter) error {
	buf := make([]byte, streamCopyChunkSize)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			if err := w.SendChunk(buf[:n]); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

// extractCompletedResponseJSON 在宿主发起非流式 Responses 请求时，因为 OpenAI 订阅直连
// 强制要求 stream=true，此处仅从原生 SSE 中取出 response.completed 的原始 response 对象，
// 不做任何向 Chat Completions 的协议翻译。
func extractCompletedResponseJSON(body io.Reader, accountLabel string) ([]byte, error) {
	var completedRaw []byte
	var streamErr error
	err := scanSSEEvents(body, func(eventName string, data string) error {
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
		case "response.completed", "response.incomplete":
			if respObj, ok := payload["response"]; ok && respObj != nil {
				if encoded, err := json.Marshal(respObj); err == nil {
					completedRaw = encoded
				}
			}
		case "response.failed":
			streamErr = errors.New(formatSSEFailure(payload, accountLabel))
		case "error":
			streamErr = errors.New(formatSSEFailure(payload, accountLabel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if streamErr != nil {
		return nil, streamErr
	}
	if len(completedRaw) == 0 {
		return nil, fmt.Errorf("OpenAI Responses 流未返回 response.completed 终态对象")
	}
	return completedRaw, nil
}

func formatSSEFailure(payload map[string]any, accountLabel string) string {
	code, msg := "", ""
	if respObj, ok := payload["response"].(map[string]any); ok {
		if errObj, ok := respObj["error"].(map[string]any); ok {
			code = firstNonEmpty(strOf(errObj["code"]), strOf(errObj["type"]))
			msg = strOf(errObj["message"])
		}
	}
	if errObj, ok := payload["error"].(map[string]any); ok {
		code = firstNonEmpty(code, strOf(errObj["code"]), strOf(errObj["type"]))
		msg = firstNonEmpty(msg, strOf(errObj["message"]))
	}
	code = firstNonEmpty(code, strOf(payload["code"]), strOf(payload["type"]))
	msg = firstNonEmpty(msg, strOf(payload["message"]))
	raw, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": msg}})
	return formatOpenAIHTTPError(502, raw, accountLabel)
}

func scanSSEEvents(r io.Reader, handle func(eventName string, data string) error) error {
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

func decodeJSONObject(raw string) (map[string]any, bool) {
	var obj map[string]any
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return nil, false
	}
	return obj, true
}
