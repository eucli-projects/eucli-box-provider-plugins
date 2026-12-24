package workbuddy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
)

const (
	EditionChina = "china"
	EditionIntl  = "intl"

	openAISDKVersion = "7.39.0"
	nodeRuntimeVer   = "v22.21.1"
)

type BuiltinModel struct {
	ID      string
	Name    string
	Efforts []string
}

type Site struct {
	Edition  string
	ID       string
	Name     string
	Endpoint string
	Platform string
	App      string
	CLI      string
	AppName  string
	Runtime  string
	Messages bool
	Models   []BuiltinModel
}

var (
	chinaSite = Site{
		Edition:  EditionChina,
		ID:       "workbuddy",
		Name:     "WorkBuddy",
		Endpoint: "https://copilot.tencent.com",
		Platform: "workbuddy",
		App:      "5.13.2",
		CLI:      "2.185.0",
		AppName:  "WorkBuddy",
		Runtime:  "local-agent",
		Messages: true,
		Models: []BuiltinModel{
			{ID: "auto", Name: "Auto"},
			{ID: "deepseek-v4.1-flash", Name: "Deepseek-V4.1-Flash", Efforts: []string{"none", "low", "high", "max"}},
			{ID: "deepseek-v4-pro", Name: "Deepseek-V4-Pro", Efforts: []string{"none", "high", "xhigh"}},
			{ID: "glm-5.3", Name: "GLM-5.3", Efforts: []string{"low", "high", "max"}},
			{ID: "glm-5.3-flash", Name: "GLM-5.3-Flash", Efforts: []string{"low", "high", "max"}},
			{ID: "glm-5.2", Name: "GLM-5.2", Efforts: []string{"high", "xhigh"}},
			{ID: "glm-5.1", Name: "GLM-5.1"},
			{ID: "glm-5v-turbo", Name: "GLM-5v-Turbo"},
			{ID: "hy4-preview-f", Name: "Hy4 preview", Efforts: []string{"high"}},
			{ID: "hy3", Name: "Hy3", Efforts: []string{"low", "high"}},
			{ID: "hy3-x", Name: "Hy3-X", Efforts: []string{"low", "high"}},
			{ID: "minimax-m3", Name: "MiniMax-M3"},
			{ID: "kimi-k3.1-pro", Name: "Kimi-K3.1-Pro", Efforts: []string{"low", "high", "max"}},
			{ID: "kimi-k3.1-pro-highspeed", Name: "Kimi-K3.1-Pro-Highspeed", Efforts: []string{"low", "high", "max"}},
			{ID: "kimi-k3-1", Name: "Kimi-K3", Efforts: []string{"low", "high", "xhigh"}},
			{ID: "kimi-k2.7", Name: "Kimi-K2.7-Code"},
			{ID: "kimi-k2.6", Name: "Kimi-K2.6"},
		},
	}

	intlSite = Site{
		Edition:  EditionIntl,
		ID:       "workbuddy-ai",
		Name:     "WorkBuddy AI",
		Endpoint: "https://www.workbuddy.ai",
		Platform: "workbuddy-ai",
		App:      "5.12.5",
		CLI:      "2.181.0",
		AppName:  "workbuddy-ai",
		Runtime:  "local-agent",
		Messages: false,
		Models: []BuiltinModel{
			{ID: "default-model", Name: "Default"},
			{ID: "fast-model", Name: "Fast"},
			{ID: "balanced-model", Name: "Balanced"},
			{ID: "primary-model", Name: "Primary"},
			{ID: "deep-model", Name: "Deep"},
			{ID: "gpt-5.5", Name: "GPT-5.5"},
			{ID: "gpt-5.4", Name: "GPT-5.4"},
			{ID: "gpt-5.3-codex", Name: "GPT-5.3-Codex"},
			{ID: "gemini-3.1-pro", Name: "Gemini-3.1-Pro"},
			{ID: "gemini-3.5-flash", Name: "Gemini-3.5-Flash"},
			{ID: "glm-5.3", Name: "GLM-5.3", Efforts: []string{"low", "high", "max"}},
			{ID: "glm-5.2", Name: "GLM-5.2", Efforts: []string{"high", "xhigh"}},
			{ID: "hy3", Name: "Hy3", Efforts: []string{"low", "high"}},
			{ID: "kimi-k3", Name: "Kimi-K3"},
			{ID: "kimi-k2.6", Name: "Kimi-K2.6"},
			{ID: "minimax-m3", Name: "MiniMax-M3"},
		},
	}
)

var (
	cloudHostedPatterns = []*regexp.Regexp{
		regexp.MustCompile(`^[a-z0-9-]+\.sso\.copilot\.tencent\.com$`),
		regexp.MustCompile(`^[a-z0-9-]+\.copilot\.qq\.com$`),
		regexp.MustCompile(`^[a-z0-9-]+\.sso\.codebuddy\.cn$`),
	}
	ioaHosts = map[string]bool{
		"tencent.sso.copilot.tencent.com": true,
		"tencent.sso.codebuddy.cn":        true,
	}
	claudeModelRe = regexp.MustCompile(`(?i)^claude-`)
	customModelRe = regexp.MustCompile(`^custom(-local)?:`)
)

func (s Site) NativeMessages(modelID string) bool {
	return s.Messages && claudeModelRe.MatchString(strings.TrimSpace(modelID))
}

func (s Site) CLIAgent() string {
	return fmt.Sprintf("WorkBuddy/%s %s/%s CLI/%s", s.App, s.AppName, s.App, s.CLI)
}

func (s Site) EndpointFor(acct *Account) string {
	if acct == nil || acct.Source == "key" {
		return s.Endpoint
	}
	d := strings.ToLower(strings.TrimSpace(acct.Domain))
	if d == "" || ioaHosts[d] {
		return s.Endpoint
	}
	for _, re := range cloudHostedPatterns {
		if re.MatchString(d) {
			return "https://" + d
		}
	}
	return s.Endpoint
}

func (s Site) DomainFor(acct *Account) string {
	if acct != nil && strings.TrimSpace(acct.Domain) != "" {
		return strings.TrimSpace(acct.Domain)
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil {
		return "copilot.tencent.com"
	}
	return u.Host
}

func signHeaders(site Site, acct *Account, h http.Header) {
	h.Set("Authorization", "Bearer "+acct.Access)
	h.Set("X-User-Id", acct.UID)
	if acct.Source == "key" {
		h.Set("X-API-Key", acct.Access)
		h.Del("X-Domain")
	} else {
		h.Del("X-API-Key")
		h.Set("X-Domain", site.DomainFor(acct))
	}
	h.Set("X-Product", "SaaS")
	h.Set("X-IDE-Type", "WorkBuddy")
	h.Set("User-Agent", site.CLIAgent())
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("X-Agent-Intent", "craft")
	h.Set("X-Agent-Purpose", "conversation")
	h.Set("X-IDE-Name", "WorkBuddy")
	h.Set("X-IDE-Version", site.App)
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		h.Set("X-Tenant-Id", ent)
	} else {
		h.Del("X-Enterprise-Id")
		h.Del("X-Tenant-Id")
	}
}

func applyChatHeaders(site Site, h http.Header, modelID string) {
	if customModelRe.MatchString(modelID) {
		h.Del("X-Private-Data")
		h.Del("X-Agent-Intent")
	} else {
		h.Set("X-Private-Data", "true")
	}
	h.Set("X-Agent-Type", "main")
	if site.Runtime != "" {
		h.Set("X-Agent-Runtime", site.Runtime)
	} else {
		h.Del("X-Agent-Runtime")
	}
	h.Set("Accept", "application/json")
	h.Set("X-Stainless-Retry-Count", "0")
	h.Set("X-Stainless-Timeout", "1200")
	h.Set("X-Stainless-Lang", "js")
	h.Set("X-Stainless-Package-Version", openAISDKVersion)
	h.Set("X-Stainless-OS", stainlessOS())
	h.Set("X-Stainless-Arch", stainlessArch())
	h.Set("X-Stainless-Runtime", "node")
	h.Set("X-Stainless-Runtime-Version", nodeRuntimeVer)
}

func stainlessOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "MacOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	default:
		return "Other:" + runtime.GOOS
	}
}

func stainlessArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "arm64":
		return "arm64"
	case "386":
		return "x32"
	default:
		return "other:" + runtime.GOARCH
	}
}

func randomHex16() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func deriveID(salt string, kind string, key string) string {
	sum := sha256.Sum256([]byte(salt + "|" + kind + "|" + key))
	return hex.EncodeToString(sum[:])[:32]
}
