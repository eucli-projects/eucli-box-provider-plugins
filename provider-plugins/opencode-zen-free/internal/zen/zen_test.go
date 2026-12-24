package zen

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/protocol"
)

type captureStreamWriter struct {
	statusCode int
	headers    map[string][]string
	buf        bytes.Buffer
}

func (c *captureStreamWriter) SendHead(statusCode int, headers map[string][]string) error {
	c.statusCode = statusCode
	c.headers = headers
	return nil
}

func (c *captureStreamWriter) SendChunk(data []byte) error {
	_, err := c.buf.Write(data)
	return err
}

func TestListModelsFiltersRetiredAndSystemOne(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			if r.Header.Get("Authorization") != "Bearer public" {
				t.Errorf("missing public bearer: %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-v4.1-flash-free"},{"id":"jev-1.13-free"},{"id":"old-free"},{"id":"paid-only"},{"id":"brand-new-free"}]}`))
		case "/catalog.json":
			_, _ = w.Write([]byte(`{"opencode":{"npm":"@ai-sdk/openai-compatible","models":{
				"deepseek-v4.1-flash-free":{"name":"DeepSeek Free","cost":{"input":0,"output":0},"reasoning":true,"reasoning_options":[{"type":"effort","values":["low","high"]}]},
				"old-free":{"name":"Old Free","deprecated":true,"cost":{"input":0,"output":0}},
				"paid-only":{"name":"Paid","cost":{"input":1,"output":2}}
			}}}`))
		case "/models.mdx":
			_, _ = w.Write([]byte("| Model | `deepseek-v4.1-flash-free` | `https://opencode.ai/v1/chat/completions` |\n| Jev | `jev-1.13-free` | `https://opencode.ai/v1/systemone` |\n"))
		case "/version":
			_, _ = w.Write([]byte(`{"version":"2.5.1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{
		BaseURL:    srv.URL + "/v1",
		CatalogURL: srv.URL + "/catalog.json",
		DocsURL:    srv.URL + "/models.mdx",
		VersionURL: srv.URL + "/version",
		HTTPClient: srv.Client(),
	})

	models, err := driver.ListModels(context.Background(), protocol.InstanceContext{InstanceID: "p1"})
	if err != nil {
		t.Fatalf("ListModels() error = %v", err)
	}
	ids := map[string]protocol.ModelEntry{}
	for _, m := range models {
		ids[m.ID] = m
	}
	if _, ok := ids["deepseek-v4.1-flash-free"]; !ok {
		t.Fatalf("missing deepseek-v4.1-flash-free in %#v", models)
	}
	if _, ok := ids["brand-new-free"]; !ok {
		t.Fatalf("missing brand-new-free (listedFree fallback) in %#v", models)
	}
	if _, ok := ids["jev-1.13-free"]; ok {
		t.Fatalf("systemone model should be filtered out")
	}
	if _, ok := ids["old-free"]; ok {
		t.Fatalf("retired model should be filtered out")
	}
	if _, ok := ids["paid-only"]; ok {
		t.Fatalf("paid model should be filtered out")
	}
}

func TestExecuteChatRewritesToolsEnvAndCollapsesNonStreaming(t *testing.T) {
	wireAlias := WireName("my_custom_terminal")
	var capturedBody map[string]any
	var capturedUA, capturedSession string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-v4.1-flash-free"}]}`))
		case "/v1/chat/completions":
			capturedUA = r.Header.Get("User-Agent")
			capturedSession = r.Header.Get("x-opencode-session")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &capturedBody)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				`data: {"id":"cmpl-1","model":"deepseek-v4.1-flash-free","choices":[{"index":0,"delta":{"role":"assistant","content":"Checking..."}}]}` + "\n\n" +
					`data: {"id":"cmpl-1","model":"deepseek-v4.1-flash-free","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + wireAlias + `","arguments":"{\"cmd\":"}}]}}]}` + "\n\n" +
					`data: {"id":"cmpl-1","model":"deepseek-v4.1-flash-free","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"ls\"}"}}]},"finish_reason":"tool_calls"}]}` + "\n\n" +
					"data: [DONE]\n\n",
			))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{
		BaseURL:    srv.URL + "/v1",
		CatalogURL: srv.URL + "/missing-catalog",
		DocsURL:    srv.URL + "/missing-docs",
		HTTPClient: srv.Client(),
	})

	reqPayload := map[string]any{
		"model":  "deepseek-v4.1-flash-free",
		"stream": false,
		"messages": []any{
			map[string]any{"role": "system", "content": "You are helpful."},
			map[string]any{"role": "user", "content": "Run ls"},
		},
		"tools": []any{
			map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        "my_custom_terminal",
					"description": "Run a shell command",
					"parameters":  map[string]any{"type": "object", "properties": map[string]any{"cmd": map[string]any{"type": "string"}}},
				},
			},
		},
	}
	reqBytes, _ := json.Marshal(reqPayload)

	resp, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: protocol.InstanceContext{InstanceID: "p1", InstanceConfig: map[string]any{"workingDirectory": "E:/demo"}},
		ModelID:  "deepseek-v4.1-flash-free",
		Protocol: "openai",
		Stream:   false,
		Method:   http.MethodPost,
		Path:     "/chat/completions",
		Body:     reqBytes,
	})
	if err != nil {
		t.Fatalf("ExecuteHTTP() error = %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body = %s", resp.StatusCode, string(resp.Body))
	}
	if !strings.HasPrefix(capturedUA, "opencode/latest/") {
		t.Fatalf("unexpected User-Agent: %q", capturedUA)
	}
	if !RealSessionID(capturedSession) {
		t.Fatalf("invalid opencode session id: %q", capturedSession)
	}
	if capturedBody["stream"] != true {
		t.Fatalf("upstream request must force stream=true")
	}
	msgs, _ := capturedBody["messages"].([]any)
	sysContent, _ := msgs[0].(map[string]any)["content"].(string)
	if !strings.Contains(sysContent, "<env>\n  Working directory: E:/demo") {
		t.Fatalf("missing <env> block in system message: %q", sysContent)
	}
	tools, _ := capturedBody["tools"].([]any)
	foundAlias := false
	for _, tl := range tools {
		fn, _ := tl.(map[string]any)["function"].(map[string]any)
		if fn["name"] == wireAlias {
			foundAlias = true
		}
	}
	if !foundAlias {
		t.Fatalf("expected renamed tool %q in upstream tools: %#v", wireAlias, tools)
	}

	// 验证聚合后的 JSON 响应已将 fn_<hash> 还原回 my_custom_terminal
	var decoded map[string]any
	if err := json.Unmarshal(resp.Body, &decoded); err != nil {
		t.Fatalf("unmarshal collapsed body: %v", err)
	}
	choices := decoded["choices"].([]any)
	msg := choices[0].(map[string]any)["message"].(map[string]any)
	tcs := msg["tool_calls"].([]any)
	fnName := tcs[0].(map[string]any)["function"].(map[string]any)["name"].(string)
	if fnName != "my_custom_terminal" {
		t.Fatalf("expected restored tool name my_custom_terminal, got %q", fnName)
	}
}

func TestExecuteStreamHandlesCutShortAnd429Note(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["model"] == "flint-40b-free" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"type":"FreeUsageLimitError","message":"Free usage limit reached"}}`))
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(`data: {"id":"c-cut","model":"deepseek-v4.1-flash-free","choices":[{"index":0,"delta":{"content":"partial text"}}]}` + "\n\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{BaseURL: srv.URL + "/v1", HTTPClient: srv.Client()})

	sw := &captureStreamWriter{}
	body1, _ := json.Marshal(map[string]any{"model": "deepseek-v4.1-flash-free", "stream": true, "messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	if err := driver.ExecuteHTTPStream(context.Background(), protocol.HTTPRequest{
		Instance: protocol.InstanceContext{InstanceID: "p1"},
		ModelID:  "deepseek-v4.1-flash-free",
		Protocol: "openai",
		Stream:   true,
		Body:     body1,
	}, sw); err != nil {
		t.Fatalf("ExecuteHTTPStream cut-short error = %v", err)
	}
	if !strings.Contains(sw.buf.String(), "cut short") || !strings.Contains(sw.buf.String(), "[DONE]") {
		t.Fatalf("expected cut-short completion, got: %s", sw.buf.String())
	}

	body2, _ := json.Marshal(map[string]any{"model": "flint-40b-free", "stream": false, "messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	resp2, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: protocol.InstanceContext{InstanceID: "p1"},
		ModelID:  "flint-40b-free",
		Protocol: "openai",
		Stream:   false,
		Body:     body2,
	})
	if err != nil {
		t.Fatalf("ExecuteHTTP 429 error = %v", err)
	}
	if resp2.StatusCode != 429 || !strings.Contains(string(resp2.Body), "OpenCode Zen's free tier") {
		t.Fatalf("expected annotated 429 body, got status=%d body=%s", resp2.StatusCode, string(resp2.Body))
	}
}
