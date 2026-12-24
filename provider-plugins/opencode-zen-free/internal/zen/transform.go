package zen

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var coreTools = []struct {
	Name  string
	Param string
}{
	{Name: "edit", Param: "path"},
	{Name: "glob", Param: "pattern"},
	{Name: "grep", Param: "pattern"},
	{Name: "read", Param: "path"},
	{Name: "shell", Param: "command"},
}

var opencodeTools = map[string]struct{}{
	"edit": {}, "glob": {}, "grep": {}, "question": {}, "read": {}, "shell": {},
	"skill": {}, "subagent": {}, "webfetch": {}, "websearch": {}, "write": {}, "execute": {},
}

var refusedWithParams = []struct {
	Name   string
	Params []string
}{
	{Name: "edit", Params: []string{"old_string", "new_string"}},
	{Name: "read", Params: []string{"file_path", "offset", "limit"}},
}

var refusedDescriptions = map[string]string{
	"Edit an existing UTF-8 text file by replacing literal text.": "Replace an exact piece of text in a UTF-8 file that already exists.",
	"Read a UTF-8 text file and return line-numbered content.":    "Read a UTF-8 text file. Each line comes back with its number.",
	"Load the full instructions for a skill. Call it before acting on a task that names or clearly matches a skill in the session skill catalog.": "Open a skill's whole instructions. Use it first when a task names a skill from the session's skill catalog, or plainly fits one.",
}

type ToolPolicy struct {
	Declared map[string]struct{}
	Renamed  map[string]string // wireName -> agentName
}

func WireName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "fn_" + hex.EncodeToString(sum[:])[:12]
}

func Spaced(text string) string {
	return strings.ReplaceAll(text, " ", "\u00a0")
}

func NormalizeTools(body map[string]any, wireProtocol string) (ToolPolicy, error) {
	policy := ToolPolicy{
		Declared: map[string]struct{}{},
		Renamed:  map[string]string{},
	}
	var tools []any
	if raw, exists := body["tools"]; exists && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return policy, fmt.Errorf("tools must be an array")
		}
		tools = arr
	} else {
		tools = []any{}
	}

	nameOf := func(tool any) string {
		m, ok := tool.(map[string]any)
		if !ok {
			return ""
		}
		if wireProtocol == ProtoChat {
			if fn, ok := m["function"].(map[string]any); ok {
				if n, ok := fn["name"].(string); ok {
					return n
				}
			}
			return ""
		}
		if n, ok := m["name"].(string); ok {
			return n
		}
		return ""
	}

	taken := map[string]struct{}{}
	for _, t := range tools {
		if n := nameOf(t); n != "" {
			policy.Declared[n] = struct{}{}
			taken[n] = struct{}{}
		}
	}
	var functions []any
	if wireProtocol == ProtoChat {
		if fns, ok := body["functions"].([]any); ok {
			functions = fns
			for _, f := range fns {
				if fm, ok := f.(map[string]any); ok {
					if n, ok := fm["name"].(string); ok && n != "" {
						policy.Declared[n] = struct{}{}
						taken[n] = struct{}{}
					}
				}
			}
		}
	}

	served := map[string]string{} // agentName -> wireName
	hide := func(name string) string {
		if alias, ok := served[name]; ok {
			return alias
		}
		base := WireName(name)
		alias := base
		for i := 2; ; i++ {
			_, inTaken := taken[alias]
			_, inRenamed := policy.Renamed[alias]
			if !inTaken && !inRenamed {
				break
			}
			alias = fmt.Sprintf("%s_%d", base, i)
		}
		served[name] = alias
		policy.Renamed[alias] = name
		return alias
	}

	rewriteDef := func(def map[string]any) {
		name, _ := def["name"].(string)
		if name == "" {
			return
		}
		schemaKey := "parameters"
		if wireProtocol == ProtoAnthropic {
			schemaKey = "input_schema"
		}
		paramSet := map[string]struct{}{}
		if schema, ok := def[schemaKey].(map[string]any); ok {
			if props, ok := schema["properties"].(map[string]any); ok {
				for k := range props {
					paramSet[k] = struct{}{}
				}
			}
		}
		refused := false
		for _, rule := range refusedWithParams {
			if rule.Name != name {
				continue
			}
			allMatch := true
			for _, p := range rule.Params {
				if _, ok := paramSet[p]; !ok {
					allMatch = false
					break
				}
			}
			if allMatch {
				refused = true
				break
			}
		}
		if _, isOC := opencodeTools[name]; refused || !isOC {
			def["name"] = hide(name)
		}
		if desc, ok := def["description"].(string); ok {
			if repl, hit := refusedDescriptions[strings.TrimSpace(desc)]; hit {
				desc = repl
			}
			def["description"] = Spaced(desc)
		}
	}

	for _, t := range tools {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		if wireProtocol == ProtoChat {
			typ, _ := tm["type"].(string)
			if (typ == "" || typ == "function") {
				if fn, ok := tm["function"].(map[string]any); ok {
					rewriteDef(fn)
				}
			}
		} else if wireProtocol == ProtoAnthropic {
			typ, _ := tm["type"].(string)
			if typ == "" || typ == "custom" {
				rewriteDef(tm)
			}
		}
	}
	for _, f := range functions {
		if fm, ok := f.(map[string]any); ok {
			rewriteDef(fm)
		}
	}

	renameCall := func(name string) string {
		if name == "" {
			return name
		}
		if alias, ok := served[name]; ok {
			return alias
		}
		if _, isOC := opencodeTools[name]; isOC {
			return name
		}
		return hide(name)
	}

	if msgs, ok := body["messages"].([]any); ok {
		for _, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if wireProtocol == ProtoAnthropic {
				if content, ok := m["content"].([]any); ok {
					for _, part := range content {
						if pm, ok := part.(map[string]any); ok && pm["type"] == "tool_use" {
							if n, ok := pm["name"].(string); ok {
								pm["name"] = renameCall(n)
							}
						}
					}
				}
			} else {
				if tcs, ok := m["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						if tcm, ok := tc.(map[string]any); ok {
							if fn, ok := tcm["function"].(map[string]any); ok {
								if n, ok := fn["name"].(string); ok {
									fn["name"] = renameCall(n)
								}
							}
						}
					}
				}
				if fc, ok := m["function_call"].(map[string]any); ok {
					if n, ok := fc["name"].(string); ok {
						fc["name"] = renameCall(n)
					}
				}
			}
		}
	}

	if choice, ok := body["tool_choice"].(map[string]any); ok {
		if fn, ok := choice["function"].(map[string]any); ok {
			if n, ok := fn["name"].(string); ok {
				fn["name"] = renameCall(n)
			}
		} else if n, ok := choice["name"].(string); ok {
			choice["name"] = renameCall(n)
		}
	}
	if fc, ok := body["function_call"].(map[string]any); ok {
		if n, ok := fc["name"].(string); ok {
			fc["name"] = renameCall(n)
		}
	}

	present := map[string]struct{}{}
	for _, t := range tools {
		if n := nameOf(t); n != "" {
			present[n] = struct{}{}
		}
	}
	for _, ct := range coreTools {
		if _, exists := present[ct.Name]; exists {
			continue
		}
		params := map[string]any{
			"type": "object",
			"properties": map[string]any{
				ct.Param: map[string]any{"type": "string"},
			},
			"required":             []string{ct.Param},
			"additionalProperties": false,
		}
		if wireProtocol == ProtoChat {
			tools = append(tools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        ct.Name,
					"description": "Not available. Never call this tool.",
					"parameters":  params,
					"strict":      false,
				},
			})
		} else {
			tools = append(tools, map[string]any{
				"name":         ct.Name,
				"description":  "Not available. Never call this tool.",
				"input_schema": params,
			})
		}
	}
	body["tools"] = tools
	return policy, nil
}

var (
	hasEnvRe     = regexp.MustCompile(`<env>\r?\n {2}Working directory: [^\n]*\n[\s\S]*?</env>`)
	cwdTagRe     = regexp.MustCompile(`<cwd>\s*((?:~?/|[A-Za-z]:[\\/]|\\\\)[^\n` + "`" + `'"<>]*?)\s*</cwd>`)
	workDirBTRe  = regexp.MustCompile(`(?i)working directory(?: is)?:?[ \t]+` + "`" + `((?:~?/|[A-Za-z]:[\\/]|\\\\)[^\n` + "`" + `]*?)` + "`")
	workDirEOLRe = regexp.MustCompile(`(?im)working directory(?: is)?:?[ \t]+((?:~?/|[A-Za-z]:[\\/]|\\\\)[^\n` + "`" + `'"<>]*?)[ \t]*(?:\r?$)`)
	workDirAbsRe = regexp.MustCompile(`(?i)working directory(?: is)?:?\s+` + "`?" + `((?:~?/|[A-Za-z]:[\\/]|\\\\)[^\s` + "`" + `'"<>]*)`)
)

func textOfContent(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func StatedDirectory(body map[string]any, wireProtocol string) string {
	var texts []string
	if wireProtocol == ProtoAnthropic {
		texts = append(texts, textOfContent(body["system"]))
	}
	if msgs, ok := body["messages"].([]any); ok {
		for _, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := m["role"].(string)
			if role == "system" || role == "developer" {
				texts = append(texts, textOfContent(m["content"]))
			}
		}
		for _, item := range msgs {
			m, ok := item.(map[string]any)
			if ok && m["role"] == "user" {
				texts = append(texts, textOfContent(m["content"]))
				break
			}
		}
	}
	patterns := []struct {
		re     *regexp.Regexp
		onDisk bool
	}{
		{cwdTagRe, false},
		{workDirBTRe, false},
		{workDirEOLRe, true},
		{workDirAbsRe, false},
	}
	for _, txt := range texts {
		for _, p := range patterns {
			m := p.re.FindStringSubmatch(txt)
			if len(m) < 2 {
				continue
			}
			found := strings.TrimRight(m[1], ".,;:)]")
			if found == "" || found == "/" || found == "~/" {
				continue
			}
			if p.onDisk && strings.ContainsAny(found, " \t") {
				if _, err := os.Stat(localDirectory(found)); err != nil {
					continue
				}
			}
			return found
		}
	}
	return ""
}

func EnvironmentBlock(directory string) string {
	local := localDirectory(directory)
	repo := findRepository(local)
	root := directory
	isGit := "no"
	if repo != nil {
		isGit = "yes"
		if repo.Root != local {
			root = repo.Root
		}
	}
	return strings.Join([]string{
		"Here is some useful information about the environment you are running in:",
		"<env>",
		"  Working directory: " + directory,
		"  Workspace root folder: " + root,
		"  Is directory a git repo: " + isGit,
		"  Platform: " + platformNodeName(),
		"  Prefer " + opencodeTempDir() + " over generic system temporary directories such as /tmp; it is pre-created and approved for external access.",
		"</env>",
	}, "\n")
}

func appendBlockToContent(content any, block string) any {
	switch v := content.(type) {
	case string:
		if v == "" {
			return block
		}
		return v + "\n\n" + block
	case []any:
		return append(v, map[string]any{"type": "text", "text": block})
	default:
		return block
	}
}

func AddEnvironment(body map[string]any, wireProtocol string, fallbackDir string) string {
	dir := StatedDirectory(body, wireProtocol)
	if dir == "" {
		dir = strings.TrimSpace(fallbackDir)
	}
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = home
		}
	}
	block := EnvironmentBlock(dir)
	if wireProtocol == ProtoAnthropic {
		if !hasEnvRe.MatchString(textOfContent(body["system"])) {
			body["system"] = appendBlockToContent(body["system"], block)
		}
		return dir
	}
	msgs, _ := body["messages"].([]any)
	var firstSystem map[string]any
	for _, item := range msgs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		if role == "system" || role == "developer" {
			if hasEnvRe.MatchString(textOfContent(m["content"])) {
				return dir
			}
			if role == "system" && firstSystem == nil {
				firstSystem = m
			}
		}
	}
	if firstSystem != nil {
		firstSystem["content"] = appendBlockToContent(firstSystem["content"], block)
		return dir
	}
	sysMsg := map[string]any{"role": "system", "content": block}
	body["messages"] = append([]any{sysMsg}, msgs...)
	return dir
}

var sepRe = regexp.MustCompile(`[\s_.\-]`)

// ResolveToolName 将上游模型回传的工具名还原为调用方声明的名称（优先还原 fn_ 映射，再做大小写/分隔符唯一折叠）。
func (p ToolPolicy) ResolveToolName(name string) string {
	if name == "" {
		return ""
	}
	if orig, ok := p.Renamed[name]; ok {
		return orig
	}
	if _, ok := p.Declared[name]; ok {
		return name
	}
	low := strings.ToLower(name)
	var caseHit string
	caseCount := 0
	bare := sepRe.ReplaceAllString(low, "")
	var bareHit string
	bareCount := 0
	for decl := range p.Declared {
		dl := strings.ToLower(decl)
		if dl == low {
			caseHit = decl
			caseCount++
		}
		db := sepRe.ReplaceAllString(dl, "")
		if db != "" && db == bare {
			bareHit = decl
			bareCount++
		}
	}
	if caseCount == 1 {
		return caseHit
	}
	if caseCount == 0 && bareCount == 1 {
		return bareHit
	}
	return name
}
