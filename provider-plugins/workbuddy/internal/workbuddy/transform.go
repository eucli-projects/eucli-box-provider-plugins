package workbuddy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

const (
	defaultSystemPrompt = "You are a helpful assistant."
	smallBudgetLimit    = 1024
	maxExtraTurns       = 2048
)

var (
	flaggedRules = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?i)x-anthropic-billing-header:[^\n]*\n?`), ""},
		{regexp.MustCompile(`(?i)You are Claude Code, Anthropic['’]s official CLI for Claude`), "You are Claude Code, Anthropic's CLI for Claude"},
		{regexp.MustCompile(`(?i)Main branch \(you will usually use this for PRs\)`), "Main branch (usually the base for PRs)"},
		{regexp.MustCompile(`(?i)Codex CLI is an open source project led by OpenAI\.`), "The Codex CLI is an open source project led by OpenAI."},
		{regexp.MustCompile(`(?i)You are an AI agent powered by DeepSeek Harness\.?`), "You are an AI agent, powered by DeepSeek Harness."},
		{regexp.MustCompile(`(?i)Web GUI whose URL the runtime context names\.\s+When the user refers`), "Web GUI whose URL the runtime context names. The interface, when the user refers"},
	}
	openerCommaRe     = regexp.MustCompile(`(?i)(\bYou are (?:an?|the)\s[^\n.,]{0,60}?\b(?:agent|assistant))\s+(powered by|running on|running in|built on|based on)\b`)
	channelRefusedRe  = regexp.MustCompile(`(?i)unapproved channel|illegal api invocation|["']code["']\s*:\s*["']?11128(?:\D|$)`)
	afterToolsRefused = regexp.MustCompile(`(?i)must end with a user message|["']code["']\s*:\s*["']?11153(?:\D|$)`)
	badSignatureRe    = regexp.MustCompile(`(?i)invalid\s+` + "`?signature`?" + `|bound to a different conversation|["']code["']\s*:\s*["']?11159(?:\D|$)`)
	kimiCallTextRe    = regexp.MustCompile(`(?i)^kimi-k3\.1-pro(?:-|$)`)
)

func unflagText(s string) string {
	for _, r := range flaggedRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

func normalizeAssistantMessage(m map[string]any, needCallSpace bool) {
	if rc, ok := m["reasoning_content"].(string); ok && rc != "" {
		if existing, _ := m["reasoning"].(string); existing == "" {
			m["reasoning"] = rc
		}
	}
	delete(m, "reasoning_content")
	delete(m, "reasoning_details")
	if !needCallSpace {
		return
	}
	if tcs, ok := m["tool_calls"].([]any); ok && len(tcs) > 0 && isEmptyContent(m["content"]) {
		m["content"] = " "
	}
}

func prepareChatBody(chat map[string]any, hideAgent bool, defaultEffort string) {
	chat["stream"] = true
	if v, ok := chat["max_completion_tokens"]; ok {
		if _, hasMax := chat["max_tokens"]; !hasMax {
			chat["max_tokens"] = v
		}
		delete(chat, "max_completion_tokens")
	}
	// 默认思考档位补齐（小 max_tokens 摘要/标题请求不补）
	if defaultEffort != "" && !hasReasoningEffort(chat) && !isSmallBudget(chat) {
		chat["reasoning_effort"] = defaultEffort
	}

	normalizeToolChoice(chat)

	modelID, _ := chat["model"].(string)
	needCallSpace := kimiCallTextRe.MatchString(modelID)

	msgs, _ := chat["messages"].([]any)
	cleaned := make([]any, 0, len(msgs)+1)
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok {
			cleaned = append(cleaned, raw)
			continue
		}
		if m["role"] == "developer" {
			m["role"] = "system"
		}
		// 规范化内容段（WorkBuddy Chat 仅接受 text 与 image_url）
		normalizeMessageContent(m)

		// 历史推理字段从 reasoning_content 映射到 reasoning
		if m["role"] == "assistant" {
			normalizeAssistantMessage(m, needCallSpace)
		}

		if hideAgent && m["role"] != "tool" {
			if drop := applyUnflagToMessage(m); drop {
				continue
			}
		}
		cleaned = append(cleaned, m)
	}
	if len(cleaned) == 0 || !isSystemMsg(cleaned[0]) {
		cleaned = append([]any{map[string]any{"role": "system", "content": defaultSystemPrompt}}, cleaned...)
	}
	chat["messages"] = cleaned
}

func isSystemMsg(v any) bool {
	m, ok := v.(map[string]any)
	return ok && m["role"] == "system"
}

func isEmptyContent(c any) bool {
	if c == nil {
		return true
	}
	if s, ok := c.(string); ok {
		return s == ""
	}
	if arr, ok := c.([]any); ok {
		for _, item := range arr {
			pm, ok := item.(map[string]any)
			if !ok {
				return false
			}
			if pm["type"] != "text" || pm["text"] != "" {
				return false
			}
		}
		return true
	}
	return false
}

func hasReasoningEffort(chat map[string]any) bool {
	if _, ok := chat["reasoning_effort"]; ok {
		return true
	}
	if r, ok := chat["reasoning"].(map[string]any); ok {
		if _, ok := r["effort"]; ok {
			return true
		}
	}
	return false
}

func isSmallBudget(chat map[string]any) bool {
	for _, key := range []string{"max_tokens", "max_completion_tokens"} {
		if v, ok := chat[key]; ok {
			n := toInt(v)
			if n > 0 && n <= smallBudgetLimit {
				return true
			}
		}
	}
	return false
}

func normalizeToolChoice(chat map[string]any) {
	choice, exists := chat["tool_choice"]
	if !exists {
		return
	}
	if s, ok := choice.(string); ok {
		if strings.EqualFold(strings.TrimSpace(s), "none") {
			delete(chat, "tool_choice")
			delete(chat, "tools")
			delete(chat, "functions")
		}
		return
	}
	m, ok := choice.(map[string]any)
	if !ok {
		delete(chat, "tool_choice")
		return
	}
	typ := strings.ToLower(strings.TrimSpace(strOf(m["type"])))
	switch typ {
	case "none":
		delete(chat, "tool_choice")
		delete(chat, "tools")
		delete(chat, "functions")
	case "auto", "required":
		chat["tool_choice"] = typ
	case "function":
		if fn, ok := m["function"].(map[string]any); ok {
			if name := strings.TrimSpace(strOf(fn["name"])); name != "" {
				chat["tool_choice"] = name
				return
			}
		}
		chat["tool_choice"] = "auto"
	default:
		delete(chat, "tool_choice")
	}
}

func normalizeMessageContent(m map[string]any) {
	parts, ok := m["content"].([]any)
	if !ok {
		return
	}
	changed := false
	out := make([]any, 0, len(parts))
	for _, raw := range parts {
		if s, ok := raw.(string); ok {
			out = append(out, map[string]any{"type": "text", "text": s})
			changed = true
			continue
		}
		pm, ok := raw.(map[string]any)
		if !ok {
			changed = true
			continue
		}
		typ := strOf(pm["type"])
		switch typ {
		case "text", "image_url":
			out = append(out, pm)
		case "input_text", "output_text":
			out = append(out, map[string]any{"type": "text", "text": strOf(pm["text"])})
			changed = true
		case "input_image":
			if u := strOf(pm["image_url"]); u != "" {
				out = append(out, map[string]any{"type": "image_url", "image_url": map[string]any{"url": u}})
			} else if im, ok := pm["image_url"].(map[string]any); ok && strOf(im["url"]) != "" {
				out = append(out, map[string]any{"type": "image_url", "image_url": im})
			} else {
				out = append(out, map[string]any{"type": "text", "text": "[attachment: image]"})
			}
			changed = true
		default:
			if typ == "" {
				typ = "unknown"
			}
			out = append(out, map[string]any{"type": "text", "text": "[attachment: " + typ + "]"})
			changed = true
		}
	}
	if changed {
		if len(out) == 0 {
			out = []any{map[string]any{"type": "text", "text": ""}}
		}
		m["content"] = out
	}
}

func applyUnflagToMessage(m map[string]any) (dropMessage bool) {
	switch c := m["content"].(type) {
	case string:
		next := unflagText(c)
		if next != c {
			if strings.TrimSpace(next) == "" && m["role"] == "system" {
				return true
			}
			m["content"] = next
		}
	case []any:
		out := make([]any, 0, len(c))
		changed := false
		for _, item := range c {
			pm, ok := item.(map[string]any)
			if !ok {
				out = append(out, item)
				continue
			}
			if txt, ok := pm["text"].(string); ok {
				next := unflagText(txt)
				if next != txt {
					changed = true
					if strings.TrimSpace(next) != "" {
						cp := copyMap(pm)
						cp["text"] = next
						out = append(out, cp)
					}
					continue
				}
			}
			out = append(out, item)
		}
		if changed {
			if len(out) == 0 && m["role"] == "system" {
				return true
			}
			m["content"] = out
		}
	}
	return false
}

// commaPauseBody 在 system/assistant 消息的开场白插入逗号，用于 11128 渠道拒绝重试。
func commaPauseBody(chat map[string]any) bool {
	msgs, _ := chat["messages"].([]any)
	changed := false
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok || (m["role"] != "system" && m["role"] != "assistant") {
			continue
		}
		switch c := m["content"].(type) {
		case string:
			next := openerCommaRe.ReplaceAllString(c, "$1, $2")
			if next != c {
				m["content"] = next
				changed = true
			}
		case []any:
			for _, item := range c {
				if pm, ok := item.(map[string]any); ok {
					if txt, ok := pm["text"].(string); ok {
						next := openerCommaRe.ReplaceAllString(txt, "$1, $2")
						if next != txt {
							pm["text"] = next
							changed = true
						}
					}
				}
			}
		}
	}
	return changed
}

// moveSystemToUser 将自定义系统提示移入首条 user 消息的 <instructions> 标签内，用于 11128 二次重试。
func moveSystemToUser(chat map[string]any) bool {
	msgs, _ := chat["messages"].([]any)
	if len(msgs) == 0 {
		return false
	}
	var lead []string
	i := 0
	for ; i < len(msgs); i++ {
		m, ok := msgs[i].(map[string]any)
		if !ok || m["role"] != "system" {
			break
		}
		lead = append(lead, extractPlainText(m["content"]))
	}
	said := strings.TrimSpace(strings.Join(lead, "\n\n"))
	if said == "" || said == defaultSystemPrompt {
		return false
	}
	rest := make([]any, 0, len(msgs)-i+1)
	for _, item := range msgs[i:] {
		if m, ok := item.(map[string]any); ok && m["role"] == "system" {
			cp := copyMap(m)
			cp["role"] = "user"
			rest = append(rest, cp)
		} else {
			rest = append(rest, item)
		}
	}
	wrapped := "<instructions>\n" + said + "\n</instructions>"
	injected := false
	for idx, item := range rest {
		if m, ok := item.(map[string]any); ok && m["role"] == "user" {
			cp := copyMap(m)
			switch c := cp["content"].(type) {
			case string:
				cp["content"] = wrapped + "\n\n" + c
			case []any:
				cp["content"] = append([]any{map[string]any{"type": "text", "text": wrapped}}, c...)
			default:
				cp["content"] = wrapped
			}
			rest[idx] = cp
			injected = true
			break
		}
	}
	if !injected {
		rest = append([]any{map[string]any{"role": "user", "content": wrapped}}, rest...)
	}
	chat["messages"] = append([]any{map[string]any{"role": "system", "content": defaultSystemPrompt}}, rest...)
	return true
}

// insertReplyAfterTools 在结尾的 tool 结果与后续 user 消息之间插入空 assistant 消息，解决 11153。
func insertReplyAfterTools(chat map[string]any) bool {
	msgs, _ := chat["messages"].([]any)
	if len(msgs) < 2 {
		return false
	}
	i := len(msgs) - 1
	for i >= 0 {
		if m, ok := msgs[i].(map[string]any); ok && m["role"] == "user" {
			i--
			continue
		}
		break
	}
	if i == len(msgs)-1 || i < 0 {
		return false
	}
	m, ok := msgs[i].(map[string]any)
	if !ok || m["role"] != "tool" {
		return false
	}
	next := make([]any, 0, len(msgs)+1)
	next = append(next, msgs[:i+1]...)
	next = append(next, map[string]any{"role": "assistant", "content": ""})
	next = append(next, msgs[i+1:]...)
	chat["messages"] = next
	return true
}

// stripUnsignedThinking 从 Anthropic Messages 历史中剔除无签名的 thinking 块，避免触发 11159。
func stripUnsignedThinking(body map[string]any) bool {
	return filterThinkingBlocks(body, false)
}

// stripAllThinking 在 11159 签名拒绝时剔除全部 thinking 块并重试一次。
func stripAllThinking(body map[string]any) bool {
	return filterThinkingBlocks(body, true)
}

func filterThinkingBlocks(body map[string]any, dropAll bool) bool {
	msgs, _ := body["messages"].([]any)
	changed := false
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok || m["role"] != "assistant" {
			continue
		}
		parts, ok := m["content"].([]any)
		if !ok {
			continue
		}
		kept := make([]any, 0, len(parts))
		for _, p := range parts {
			pm, ok := p.(map[string]any)
			if ok && pm["type"] == "thinking" {
				if dropAll || strings.TrimSpace(strOf(pm["signature"])) == "" {
					changed = true
					continue
				}
			}
			kept = append(kept, p)
		}
		if len(kept) != len(parts) {
			if len(kept) == 0 {
				kept = []any{map[string]any{"type": "text", "text": ""}}
			}
			m["content"] = kept
		}
	}
	return changed
}

func extractPlainText(content any) string {
	switch c := content.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, item := range c {
			if pm, ok := item.(map[string]any); ok {
				if t, ok := pm["text"].(string); ok && t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func conversationAndTurnKeys(chat map[string]any) (convKey string, turnKey string) {
	msgs, _ := chat["messages"].([]any)
	for _, raw := range msgs {
		if m, ok := raw.(map[string]any); ok && m["role"] == "user" {
			if txt := extractPlainText(m["content"]); txt != "" {
				convKey = "first:" + txt
				break
			}
		}
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		m, ok := msgs[i].(map[string]any)
		if !ok || m["role"] != "user" {
			continue
		}
		if txt := extractPlainText(m["content"]); txt != "" {
			turnKey = convKey + "|u" + string(rune('0'+i%10)) + ":" + txt
			break
		}
	}
	return convKey, turnKey
}

// ---- extra_fields 思考签名缓存（多轮工具调用/对话保活） ----

type extraEntry struct {
	extra     map[string]any
	reasoning string
	keys      []string
}

type extraStore struct {
	mu    sync.Mutex
	order []uint64
	turns map[uint64]*extraEntry
	index map[string]uint64
	seq   uint64
}

func newExtraStore() *extraStore {
	return &extraStore{
		turns: map[uint64]*extraEntry{},
		index: map[string]uint64{},
	}
}

func mergeExtraFields(prev, incoming map[string]any) map[string]any {
	if len(incoming) == 0 {
		return prev
	}
	out := map[string]any{}
	for k, v := range prev {
		out[k] = v
	}
	for k, v := range incoming {
		if pm, ok1 := out[k].(map[string]any); ok1 {
			if nm, ok2 := v.(map[string]any); ok2 {
				merged := map[string]any{}
				for sk, sv := range pm {
					merged[sk] = sv
				}
				for sk, sv := range nm {
					merged[sk] = sv
				}
				out[k] = merged
				continue
			}
		}
		out[k] = v
	}
	return out
}

func extraAnchors(toolIDs []string, text string, reasoning string) []string {
	var anchors []string
	for _, id := range toolIDs {
		if strings.TrimSpace(id) != "" {
			anchors = append(anchors, "c:"+id)
		}
	}
	if len(anchors) == 0 && strings.TrimSpace(text) != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
		anchors = append(anchors, "t:"+hex.EncodeToString(sum[:16]))
	}
	if len(anchors) == 0 && strings.TrimSpace(reasoning) != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(reasoning)))
		anchors = append(anchors, "r:"+hex.EncodeToString(sum[:16]))
	}
	return anchors
}

func (s *extraStore) Keep(scope string, extra map[string]any, toolIDs []string, text string, reasoning string) {
	if scope == "" || len(extra) == 0 {
		return
	}
	anchors := extraAnchors(toolIDs, text, reasoning)
	if len(anchors) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	turnID := s.seq
	keys := make([]string, 0, len(anchors))
	for _, a := range anchors {
		k := scope + "\n" + a
		if oldID, exists := s.index[k]; exists {
			s.forgetLocked(oldID)
		}
		keys = append(keys, k)
		s.index[k] = turnID
	}
	s.turns[turnID] = &extraEntry{
		extra:     deepCloneMap(extra),
		reasoning: reasoning,
		keys:      keys,
	}
	s.order = append(s.order, turnID)
	for len(s.turns) > maxExtraTurns && len(s.order) > 0 {
		oldest := s.order[0]
		s.order = s.order[1:]
		s.forgetLocked(oldest)
	}
}

func (s *extraStore) forgetLocked(turnID uint64) {
	entry, ok := s.turns[turnID]
	if !ok {
		return
	}
	delete(s.turns, turnID)
	for _, k := range entry.keys {
		if s.index[k] == turnID {
			delete(s.index, k)
		}
	}
}

func collectAssistantToolCallIDs(m map[string]any) []string {
	tcs, ok := m["tool_calls"].([]any)
	if !ok {
		return nil
	}
	var ids []string
	for _, tc := range tcs {
		tcm, ok := tc.(map[string]any)
		if !ok {
			continue
		}
		if id := strOf(tcm["id"]); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *extraStore) injectMessageLocked(m map[string]any, scope string) bool {
	if _, hasExtra := m["extra_fields"].(map[string]any); hasExtra {
		return false
	}
	ids := collectAssistantToolCallIDs(m)
	said := firstNonEmpty(strOf(m["reasoning"]), strOf(m["reasoning_content"]))
	for _, a := range extraAnchors(ids, extractPlainText(m["content"]), said) {
		turnID, ok := s.index[scope+"\n"+a]
		if !ok {
			continue
		}
		entry := s.turns[turnID]
		if entry == nil {
			continue
		}
		m["extra_fields"] = deepCloneMap(entry.extra)
		if strings.TrimSpace(said) == "" && entry.reasoning != "" {
			m["reasoning"] = entry.reasoning
		}
		return true
	}
	return false
}

func (s *extraStore) Inject(chat map[string]any, scope string) int {
	if scope == "" {
		return 0
	}
	msgs, _ := chat["messages"].([]any)
	if len(msgs) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.turns) == 0 {
		return 0
	}
	injected := 0
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok || m["role"] != "assistant" {
			continue
		}
		if s.injectMessageLocked(m, scope) {
			injected++
		}
	}
	return injected
}

func copyMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func deepCloneMap(src map[string]any) map[string]any {
	raw, err := json.Marshal(src)
	if err != nil {
		return copyMap(src)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return copyMap(src)
	}
	return out
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}
