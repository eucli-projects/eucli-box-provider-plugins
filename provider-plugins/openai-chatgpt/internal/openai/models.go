package openai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	maxModelsResponseBytes  = 4 * 1024 * 1024
	protocolOpenAIResponses = "openai_responses"
)

type rawSIWCModelsResponse struct {
	Models []rawSIWCModel `json:"models"`
	Data   []rawDataModel `json:"data"`
}

type rawSIWCModel struct {
	Slug                     string                   `json:"slug"`
	DisplayName              string                   `json:"display_name"`
	Visibility               string                   `json:"visibility"`
	DefaultReasoningLevel    string                   `json:"default_reasoning_level"`
	SupportedReasoningLevels []rawSIWCReasoningOption `json:"supported_reasoning_levels"`
}

type rawSIWCReasoningOption struct {
	Effort string `json:"effort"`
}

type rawDataModel struct {
	ID                       string                   `json:"id"`
	Name                     string                   `json:"name"`
	DefaultReasoningLevel    string                   `json:"default_reasoning_level"`
	SupportedReasoningLevels []rawSIWCReasoningOption `json:"supported_reasoning_levels"`
}

func (d *Driver) listModelsWithActiveAccount(ctx context.Context, inst protocol.InstanceContext) ([]protocol.ModelEntry, error) {
	acct, err := d.ensureActiveAccount(ctx, inst.InstanceDataDir, false)
	if err != nil {
		return nil, err
	}
	status, raw, err := d.fetchModelsRaw(ctx, acct.AccessToken)
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized {
		refreshed, rErr := d.ensureActiveAccount(ctx, inst.InstanceDataDir, true)
		if rErr != nil {
			return nil, rErr
		}
		status, raw, err = d.fetchModelsRaw(ctx, refreshed.AccessToken)
		if err != nil {
			return nil, err
		}
		acct = refreshed
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("%s", formatOpenAIHTTPError(status, raw, acct.displayLabel()))
	}
	return parseSIWCModels(raw)
}

func (d *Driver) fetchModelsRaw(ctx context.Context, accessToken string) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, d.controlAPITimeout)
	defer cancel()
	endpoint := strings.TrimRight(d.apiBaseURL, "/") + "/models"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("请求 OpenAI 模型列表失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsResponseBytes))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

func parseSIWCModels(raw []byte) ([]protocol.ModelEntry, error) {
	var payload rawSIWCModelsResponse
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("解析 OpenAI 模型列表失败: %w", err)
	}
	seen := make(map[string]struct{})
	out := make([]protocol.ModelEntry, 0, len(payload.Models)+len(payload.Data))

	for _, item := range payload.Models {
		id := strings.TrimSpace(item.Slug)
		if id == "" {
			continue
		}
		vis := strings.ToLower(strings.TrimSpace(item.Visibility))
		if vis != "" && vis != "list" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, buildSIWCModelEntry(id, item.DisplayName, item.DefaultReasoningLevel, len(item.SupportedReasoningLevels) > 0))
	}

	if len(out) == 0 {
		for _, item := range payload.Data {
			id := strings.TrimSpace(item.ID)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, buildSIWCModelEntry(id, item.Name, item.DefaultReasoningLevel, len(item.SupportedReasoningLevels) > 0))
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func buildSIWCModelEntry(id string, displayName string, defaultLevel string, hasExplicitLevels bool) protocol.ModelEntry {
	supportsReasoning := hasExplicitLevels || strings.TrimSpace(defaultLevel) != "" || inferReasoningModelID(id)
	defaultEffort := normalizeModelReasoningDefault(defaultLevel)
	if supportsReasoning && defaultEffort == "" {
		defaultEffort = "auto"
	}
	return protocol.ModelEntry{
		ID:                     id,
		Name:                   firstNonEmpty(displayName, id),
		Protocol:               protocolOpenAIResponses,
		SupportsReasoning:      supportsReasoning,
		DefaultReasoningEffort: defaultEffort,
	}
}

// inferReasoningModelID 在 OpenAI /v1/models 未显式下发 supported_reasoning_levels 字段时，
// 按官方模型家族标识识别具备原生思考能力的模型（GPT-5+/GPT-6+/o 系列/Codex），
// 缺省档位设为 auto（不强行下发 reasoning_effort，由模型原生默认控制；用户可手动选档）。
func inferReasoningModelID(modelID string) bool {
	lower := strings.ToLower(strings.TrimSpace(modelID))
	for _, prefix := range []string{"gpt-5", "gpt-6", "gpt-7", "o1", "o3", "o4", "codex"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return strings.Contains(lower, "codex") || strings.Contains(lower, "reasoning")
}

func normalizeModelReasoningDefault(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "medium", "high":
		return strings.ToLower(strings.TrimSpace(raw))
	case "xhigh":
		return "xhigh"
	case "max":
		return "max"
	default:
		return ""
	}
}

func formatOpenAIHTTPError(status int, raw []byte, accountLabel string) string {
	code, msg := extractOpenAIErrorCodeAndMessage(raw)
	acctSuffix := ""
	if strings.TrimSpace(accountLabel) != "" {
		acctSuffix = fmt.Sprintf("（当前生效账号：%s）", strings.TrimSpace(accountLabel))
	}
	switch code {
	case "subscription_sharing_usage_limit_exceeded":
		return fmt.Sprintf("ChatGPT 订阅外部应用额度已达上限%s：请在 ChatGPT 账户设置中调整限额，或在供应商账号列表中手动切换其他已登录账号。", acctSuffix)
	case "subscription_sharing_user_not_eligible":
		return fmt.Sprintf("当前 ChatGPT 账号暂无权使用官方订阅接入%s，请检查套餐资格或手动切换其他账号。", acctSuffix)
	case "subscription_sharing_invalid_user":
		return fmt.Sprintf("当前 ChatGPT 账号登录状态已失效%s，请重新登录该账号或手动切换其他账号。", acctSuffix)
	case "subscription_sharing_unsupported_capability":
		return fmt.Sprintf("当前 ChatGPT 订阅通道不支持本次请求的特定能力%s: %s", acctSuffix, firstNonEmpty(msg, code))
	case "subscription_sharing_route_not_supported":
		return fmt.Sprintf("当前 ChatGPT 订阅通道不支持该接口路径%s: %s", acctSuffix, firstNonEmpty(msg, code))
	}
	if msg != "" {
		return fmt.Sprintf("OpenAI 接口返回 HTTP %d%s: %s", status, acctSuffix, msg)
	}
	if code != "" {
		return fmt.Sprintf("OpenAI 接口返回 HTTP %d%s (%s)", status, acctSuffix, code)
	}
	return fmt.Sprintf("OpenAI 接口返回 HTTP %d%s", status, acctSuffix)
}

func extractOpenAIErrorCodeAndMessage(raw []byte) (string, string) {
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return "", strings.TrimSpace(string(raw))
	}
	if errObj, ok := payload["error"].(map[string]any); ok {
		code := firstNonEmpty(strOf(errObj["code"]), strOf(errObj["type"]))
		msg := strOf(errObj["message"])
		return code, msg
	}
	return firstNonEmpty(strOf(payload["code"]), strOf(payload["error"])), firstNonEmpty(strOf(payload["message"]), strOf(payload["detail"]))
}

func strOf(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return ""
	}
}
