package zen

import (
	"regexp"
	"sort"
	"strings"

	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/protocol"
)

const (
	DefaultBaseURL    = "https://opencode.ai/inference/v1"
	OpenAIBaseURL     = "https://opencode.ai/inference/openai/v1"
	AnthropicBaseURL  = "https://opencode.ai/inference/anthropic/v1"
	DefaultCatalogURL = "https://models.opencode.ai/api.json"
	DefaultDocsURL    = "https://raw.githubusercontent.com/anomalyco/opencode/dev/services/site/src/docs/content/console/models.mdx"
	DefaultVersionURL = "https://opencode.ai/update/api/latest/cli/npm"
	DefaultOpenCodeV  = "2.2.5"
)

const (
	ProtoChat      = "chat"
	ProtoResponses = "responses"
	ProtoAnthropic = "anthropic"
	ProtoSystemOne = "systemone"
)

type CatalogModel struct {
	Name             string              `json:"name"`
	Status           string              `json:"status"`
	Lifecycle        string              `json:"lifecycle"`
	Deprecated       bool                `json:"deprecated"`
	DeprecatedAt     any                 `json:"deprecated_at"`
	RetirementDate   any                 `json:"retirement_date"`
	Reasoning        bool                `json:"reasoning"`
	ToolCall         *bool               `json:"tool_call"`
	Cost             *CatalogCost        `json:"cost"`
	Provider         *CatalogProviderRef `json:"provider"`
	ReasoningOptions []ReasoningOption   `json:"reasoning_options"`
}

type CatalogCost struct {
	Input  *float64 `json:"input"`
	Output *float64 `json:"output"`
}

type CatalogProviderRef struct {
	NPM string `json:"npm"`
}

type ReasoningOption struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

type CatalogProvider struct {
	NPM    string                  `json:"npm"`
	Models map[string]CatalogModel `json:"models"`
}

type DiscoveredModel struct {
	ID                     string
	Name                   string
	WireProtocol           string // chat | anthropic
	BoxProtocol            string // openai | anthropic_latest
	SupportsReasoning      bool
	DefaultReasoningEffort string
}

var docsProtocolRe = regexp.MustCompile(`\|[^|]+\|\s*` + "`?" + `([^|` + "`" + `\s]+)` + "`?" + `\s*\|\s*` + "`" + `[^` + "`" + `]+\/v1\/(chat\/completions|responses|messages|systemone)` + "`")

func ParseProtocolDocs(text string) map[string]string {
	out := map[string]string{}
	matches := docsProtocolRe.FindAllStringSubmatch(text, -1)
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		switch m[2] {
		case "chat/completions":
			out[m[1]] = ProtoChat
		case "responses":
			out[m[1]] = ProtoResponses
		case "messages":
			out[m[1]] = ProtoAnthropic
		case "systemone":
			out[m[1]] = ProtoSystemOne
		}
	}
	return out
}

func sdkProtocol(npm string) string {
	switch {
	case strings.Contains(npm, "anthropic"):
		return ProtoAnthropic
	case npm == "@ai-sdk/openai":
		return ProtoResponses
	case strings.Contains(npm, "openai-compatible"):
		return ProtoChat
	default:
		return ""
	}
}

func IsRetired(model CatalogModel) bool {
	if model.Deprecated || model.DeprecatedAt != nil || model.RetirementDate != nil {
		return true
	}
	state := strings.ToLower(strings.TrimSpace(model.Status))
	if state == "" {
		state = strings.ToLower(strings.TrimSpace(model.Lifecycle))
	}
	return state == "deprecated" || state == "retired" || state == "disabled"
}

func IsFree(id string, model CatalogModel) bool {
	if IsRetired(model) {
		return false
	}
	if strings.Contains(strings.ToLower(id), "free") {
		return true
	}
	return model.Cost != nil && model.Cost.Input != nil && model.Cost.Output != nil && *model.Cost.Input == 0 && *model.Cost.Output == 0
}

func BootstrapProtocols() map[string]string {
	return map[string]string{
		"big-pickle":                  ProtoChat,
		"deepseek-v4.1-flash-free":    ProtoChat,
		"flint-40b-free":              ProtoChat,
		"hy4-flash-free":              ProtoChat,
		"iceman-free":                 ProtoChat,
		"mimo-v2.6-flash-free":        ProtoChat,
		"nemotron-3.5-lightning-free": ProtoChat,
		"nemotron-3.5-super-vl-free":  ProtoChat,
		"seaglass-alpha-free":         ProtoChat,
		"jev-1.13-free":               ProtoSystemOne,
	}
}

func zeroCost() *CatalogCost {
	z := 0.0
	return &CatalogCost{Input: &z, Output: &z}
}

func BootstrapProvider() CatalogProvider {
	return CatalogProvider{
		NPM: "@ai-sdk/openai-compatible",
		Models: map[string]CatalogModel{
			"big-pickle":                  {Name: "Big Pickle", Cost: zeroCost(), Reasoning: true},
			"deepseek-v4.1-flash-free":    {Name: "DeepSeek V4.1 Flash Free", Cost: zeroCost(), Reasoning: true, ReasoningOptions: []ReasoningOption{{Type: "effort", Values: []string{"low", "high", "max"}}}},
			"flint-40b-free":              {Name: "Flint 40B Free", Cost: zeroCost(), Reasoning: true, ReasoningOptions: []ReasoningOption{{Type: "effort", Values: []string{"low", "medium", "high", "xhigh", "max"}}}},
			"hy4-flash-free":              {Name: "Hy4 flash Free", Cost: zeroCost(), Reasoning: true, ReasoningOptions: []ReasoningOption{{Type: "effort", Values: []string{"none", "high"}}}},
			"iceman-free":                 {Name: "Iceman Free", Cost: zeroCost(), Reasoning: true},
			"mimo-v2.6-flash-free":        {Name: "MiMo-V2.6-Flash Free", Cost: zeroCost(), Reasoning: true},
			"nemotron-3.5-lightning-free": {Name: "Nemotron 3.5 Lightning Free", Cost: zeroCost(), Reasoning: true},
			"nemotron-3.5-super-vl-free":  {Name: "Nemotron 3.5 Super VL Free", Cost: zeroCost(), Reasoning: true, ReasoningOptions: []ReasoningOption{{Type: "effort", Values: []string{"none", "minimal", "low", "medium", "high", "xhigh"}}}},
			"seaglass-alpha-free":         {Name: "Seaglass Alpha Free", Cost: zeroCost(), Reasoning: true, ReasoningOptions: []ReasoningOption{{Type: "effort", Values: []string{"minimal", "low", "medium", "high", "xhigh", "max"}}}},
		},
	}
}

func resolveModelWireProtocol(id string, raw CatalogModel, hasRaw bool, provider CatalogProvider, protocols map[string]string) string {
	if proto := protocols[id]; proto != "" {
		return proto
	}
	if hasRaw {
		npm := provider.NPM
		if raw.Provider != nil && raw.Provider.NPM != "" {
			npm = raw.Provider.NPM
		}
		return sdkProtocol(npm)
	}
	if !strings.HasSuffix(id, "-free") {
		return ""
	}
	if proto := sdkProtocol(provider.NPM); proto != "" {
		return proto
	}
	return ProtoChat
}

func BuildModels(ids []string, provider CatalogProvider, protocols map[string]string) map[string]DiscoveredModel {
	out := map[string]DiscoveredModel{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || id == "__proto__" {
			continue
		}
		raw, hasRaw := provider.Models[id]
		proto := resolveModelWireProtocol(id, raw, hasRaw, provider, protocols)
		if !IsFree(id, raw) {
			continue
		}
		var boxProto string
		switch proto {
		case ProtoChat:
			boxProto = "openai"
		case ProtoAnthropic:
			boxProto = "anthropic_latest"
		default:
			// systemone 与 eucli-box 未接入的 responses 协议跳过，不暴露为不可调用模型。
			continue
		}
		name := strings.TrimSpace(raw.Name)
		if name == "" {
			name = id
		}
		defaultEffort := ""
		if raw.Reasoning {
			defaultEffort = pickDefaultEffort(raw.ReasoningOptions)
		}
		out[id] = DiscoveredModel{
			ID:                     id,
			Name:                   name,
			WireProtocol:           proto,
			BoxProtocol:            boxProto,
			SupportsReasoning:      raw.Reasoning,
			DefaultReasoningEffort: defaultEffort,
		}
	}
	return out
}

func pickDefaultEffort(opts []ReasoningOption) string {
	var values []string
	for _, o := range opts {
		if o.Type == "effort" {
			values = append(values, o.Values...)
		}
	}
	for _, preferred := range []string{"medium", "high", "low"} {
		for _, v := range values {
			if v == preferred {
				return v
			}
		}
	}
	return ""
}

func ToModelEntries(models map[string]DiscoveredModel) []protocol.ModelEntry {
	entries := make([]protocol.ModelEntry, 0, len(models))
	for _, m := range models {
		entries = append(entries, protocol.ModelEntry{
			ID:                     m.ID,
			Name:                   m.Name,
			Protocol:               m.BoxProtocol,
			SupportsReasoning:      m.SupportsReasoning,
			DefaultReasoningEffort: m.DefaultReasoningEffort,
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries
}
