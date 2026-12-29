package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

type captureStream struct {
	statusCode int
	headers    map[string][]string
	buf        bytes.Buffer
}

func (c *captureStream) SendHead(statusCode int, headers map[string][]string) error {
	c.statusCode = statusCode
	c.headers = headers
	return nil
}

func (c *captureStream) SendChunk(data []byte) error {
	_, err := c.buf.Write(data)
	return err
}

func readMaybeGzip(r *http.Request) ([]byte, error) {
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			return nil, err
		}
		defer func() { _ = gz.Close() }()
		return io.ReadAll(gz)
	}
	return io.ReadAll(r.Body)
}

func TestBrowserAuthLifecycleAndInstanceIsolation(t *testing.T) {
	var tokenPolls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/plugin/auth/state":
			_, _ = w.Write([]byte(`{"code":0,"data":{"state":"st-123","authUrl":"https://copilot.tencent.com/login"}}`))
		case "/v2/plugin/auth/token":
			if tokenPolls.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"code":11217,"msg":"pending"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"acc-1","refreshToken":"ref-1","expiresIn":3600,"refreshExpiresIn":86400,"domain":"copilot.tencent.com"}}`))
		case "/v2/plugin/login/account":
			_, _ = w.Write([]byte(`{"code":0,"data":{"uid":"u-100","nickname":"Alice","type":"personal"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dirA := filepath.Join(t.TempDir(), "inst-a")
	dirB := filepath.Join(t.TempDir(), "inst-b")
	instA := protocol.InstanceContext{InstanceID: "inst-a", InstanceDataDir: dirA, InstanceConfig: map[string]any{"edition": "china"}}
	instB := protocol.InstanceContext{InstanceID: "inst-b", InstanceDataDir: dirB, InstanceConfig: map[string]any{"edition": "china"}}

	started, err := driver.AuthStart(context.Background(), instA, "browser", nil)
	if err != nil {
		t.Fatalf("AuthStart() error = %v", err)
	}
	if started.Status != "pending" || !strings.Contains(started.VerificationURL, "version=5.13.2") {
		t.Fatalf("unexpected start result: %#v", started)
	}

	poll1, err := driver.AuthPoll(context.Background(), instA, started.AuthSessionID)
	if err != nil || poll1.Status != "pending" {
		t.Fatalf("poll1 = %#v err = %v", poll1, err)
	}
	poll2, err := driver.AuthPoll(context.Background(), instA, started.AuthSessionID)
	if err != nil || poll2.Status != "completed" || !poll2.Authenticated || poll2.AccountLabel != "Alice" {
		t.Fatalf("poll2 = %#v err = %v", poll2, err)
	}

	// 实例 B 必须与实例 A 完全隔离
	statusB, err := driver.AuthStatus(context.Background(), instB)
	if err != nil || statusB.Authenticated {
		t.Fatalf("expected instB unauthenticated, got %#v err=%v", statusB, err)
	}

	// 实例 B 用 API Key 独立认证（运行时拼接合成占位值，避免静态密钥扫描误报）
	syntheticAPIKey := "ck_" + "1234567890"
	keyRes, err := driver.AuthStart(context.Background(), instB, "api_key", map[string]any{"apiKey": syntheticAPIKey})
	if err != nil || keyRes.Status != "completed" || !keyRes.Authenticated {
		t.Fatalf("api_key auth = %#v err = %v", keyRes, err)
	}

	logoutA, err := driver.AuthLogout(context.Background(), instA, "")
	if err != nil || logoutA.Authenticated {
		t.Fatalf("AuthLogout(instA) = %#v err = %v", logoutA, err)
	}
	statusA, _ := driver.AuthStatus(context.Background(), instA)
	statusB2, _ := driver.AuthStatus(context.Background(), instB)
	if statusA.Authenticated || !statusB2.Authenticated {
		t.Fatalf("isolation broken after logout: A=%#v B=%#v", statusA, statusB2)
	}
}

func TestListModelsFreeOnlyAndDualProtocols(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/config" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{
			"agents":[{"name":"cli","models":["deepseek-v4.1-flash","deepseek-v4.1-flash-sg","claude-sonnet-5.5"]}],
			"models":[
				{"id":"deepseek-v4.1-flash","name":"Deepseek-V4.1-Flash","credits":"x0.00","supportsReasoning":true,"reasoning":{"supportedEfforts":["low","high"],"defaultEffort":"high"}},
				{"id":"deepseek-v4.1-flash-sg","name":"Deepseek-V4.1-Flash","credits":"x0.50"},
				{"id":"claude-sonnet-5.5","name":"Claude Sonnet 5.5","credits":"x1.00","supportsReasoning":true,"reasoning":{"supportedEfforts":["low","high"]}}
			]
		}}`))
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dir := t.TempDir()
	store := &AccountStore{Version: accountStoreVersion}
	store.upsertAccount(Account{Source: "browser", Edition: "china", Access: "tok-1", UID: "u1"})
	if err := writeAccountStore(dir, store); err != nil {
		t.Fatalf("writeAccountStore: %v", err)
	}

	allModels, err := driver.ListModels(context.Background(), protocol.InstanceContext{
		InstanceID: "p1", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "freeOnly": false},
	})
	if err != nil {
		t.Fatalf("ListModels(all) error = %v", err)
	}
	if len(allModels) != 3 {
		t.Fatalf("expected 3 models, got %#v", allModels)
	}
	byID := map[string]protocol.ModelEntry{}
	for _, m := range allModels {
		byID[m.ID] = m
	}
	if byID["deepseek-v4.1-flash"].Protocol != "openai" || byID["claude-sonnet-5.5"].Protocol != "anthropic_latest" {
		t.Fatalf("unexpected protocols: %#v", byID)
	}
	if byID["deepseek-v4.1-flash-sg"].Name != "Deepseek-V4.1-Flash (SG)" {
		t.Fatalf("expected disambiguated name, got %q", byID["deepseek-v4.1-flash-sg"].Name)
	}

	freeModels, err := driver.ListModels(context.Background(), protocol.InstanceContext{
		InstanceID: "p1", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "freeOnly": true},
	})
	if err != nil {
		t.Fatalf("ListModels(freeOnly) error = %v", err)
	}
	if len(freeModels) != 1 || freeModels[0].ID != "deepseek-v4.1-flash" {
		t.Fatalf("expected only free deepseek model, got %#v", freeModels)
	}
}

func TestChatExecutionGzipCollapseExtraFieldsAnd401Refresh(t *testing.T) {
	var callNum atomic.Int32
	var turn2HadExtraFields atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/config":
			_, _ = w.Write([]byte(`{"code":0,"data":{"agents":[{"name":"cli","models":["deepseek-v4.1-flash"]}],"models":[{"id":"deepseek-v4.1-flash","name":"DeepSeek","credits":0}]}}`))
		case "/v2/plugin/auth/token/refresh":
			if r.Header.Get("X-Refresh-Token") != "ref-old" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":12153,"msg":"refresh token revoked"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"tok-new","refreshToken":"ref-new","expiresIn":7200}}`))
		case "/v2/chat/completions":
			if r.Header.Get("Authorization") == "Bearer tok-old" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="copilot", error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"expired"}}`))
				return
			}
			if !strings.HasPrefix(r.Header.Get("User-Agent"), "WorkBuddy/5.13.2") {
				t.Errorf("unexpected UA: %q", r.Header.Get("User-Agent"))
			}
			raw, err := readMaybeGzip(r)
			if err != nil {
				t.Errorf("readMaybeGzip: %v", err)
			}
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			n := callNum.Add(1)
			if n == 2 {
				msgs, _ := payload["messages"].([]any)
				for _, item := range msgs {
					m, _ := item.(map[string]any)
					if m["role"] == "assistant" {
						if ef, ok := m["extra_fields"].(map[string]any); ok && ef["sig"] == "abc123" {
							turn2HadExtraFields.Store(true)
						}
					}
				}
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(
				`data: {"id":"wb-1","model":"deepseek-v4.1-flash","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"think","extra_fields":{"sig":"abc123"}}}]}` + "\n\n" +
					`data: {"id":"wb-1","model":"deepseek-v4.1-flash","choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":"stop"}]}` + "\n\n" +
					"data: [DONE]\n\n",
			))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dir := t.TempDir()
	store := &AccountStore{Version: accountStoreVersion}
	store.upsertAccount(Account{Source: "browser", Edition: "china", Access: "tok-old", Refresh: "ref-old", UID: "u1"})
	if err := writeAccountStore(dir, store); err != nil {
		t.Fatalf("writeAccountStore: %v", err)
	}
	inst := protocol.InstanceContext{InstanceID: "p1", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china"}}

	// 第 1 轮（非流式）：触发 401 -> 自动刷新 -> 聚合 SSE -> 缓存 extra_fields
	body1, _ := json.Marshal(map[string]any{
		"model":    "deepseek-v4.1-flash",
		"stream":   false,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	resp1, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Stream: false, Path: "/chat/completions", Body: body1,
	})
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("turn1 status=%d err=%v body=%s", resp1.StatusCode, err, string(resp1.Body))
	}
	var parsed map[string]any
	if err := json.Unmarshal(resp1.Body, &parsed); err != nil {
		t.Fatalf("unmarshal turn1: %v", err)
	}
	msg := parsed["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "hello" {
		t.Fatalf("expected collapsed content 'hello', got %#v", msg)
	}

	// 确认刷新后的 token 已持久化到 auth.json
	savedStore, err := readAccountStore(dir)
	if err != nil || len(savedStore.Accounts) != 1 || savedStore.Accounts[0].Access != "tok-new" || savedStore.Accounts[0].Refresh != "ref-new" {
		t.Fatalf("saved account not refreshed: %#v err=%v", savedStore, err)
	}

	// 第 2 轮（流式）：验证 extra_fields 自动回填到上一轮 assistant 消息
	body2, _ := json.Marshal(map[string]any{
		"model":  "deepseek-v4.1-flash",
		"stream": true,
		"messages": []any{
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": "hello"},
			map[string]any{"role": "user", "content": "next"},
		},
	})
	sw := &captureStream{}
	if err := driver.ExecuteHTTPStream(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Stream: true, Path: "/chat/completions", Body: body2,
	}, sw); err != nil {
		t.Fatalf("turn2 stream err=%v", err)
	}
	if !turn2HadExtraFields.Load() {
		t.Fatal("expected turn2 assistant message to receive cached extra_fields")
	}
}

func TestAnthropicMessagesStripsUnsignedThinkingAndRetries11159(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		n := attempts.Add(1)
		if n == 1 {
			// 无签名 thinking 应已被剥离，只剩带签名的 thinking
			msgs := body["messages"].([]any)
			parts := msgs[1].(map[string]any)["content"].([]any)
			for _, p := range parts {
				pm := p.(map[string]any)
				if pm["type"] == "thinking" && strOf(pm["signature"]) == "" {
					t.Errorf("unsigned thinking block leaked into upstream request")
				}
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":11159,"message":"Invalid signature in thinking block"}`))
			return
		}
		// 第 2 次重试应已剥离全部 thinking 块
		msgs := body["messages"].([]any)
		parts := msgs[1].(map[string]any)["content"].([]any)
		for _, p := range parts {
			if p.(map[string]any)["type"] == "thinking" {
				t.Errorf("thinking block should be stripped on 11159 retry")
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dir := t.TempDir()
	store := &AccountStore{Version: accountStoreVersion}
	store.upsertAccount(Account{Source: "key", Edition: "china", Access: "sk_test", UID: "anonymous_sk_test"})
	_ = writeAccountStore(dir, store)
	body, _ := json.Marshal(map[string]any{
		"model":  "claude-sonnet-5.5",
		"stream": false,
		"messages": []any{
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "thinking", "thinking": "unsigned"},
				map[string]any{"type": "thinking", "thinking": "other-vendor", "signature": "sig-bad"},
				map[string]any{"type": "text", "text": "prev"},
			}},
			map[string]any{"role": "user", "content": "continue"},
		},
	})
	resp, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: protocol.InstanceContext{InstanceID: "p-claude", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china"}},
		ModelID:  "claude-sonnet-5.5",
		Protocol: "anthropic_latest",
		Stream:   false,
		Path:     "/v1/messages",
		Body:     body,
	})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status=%d err=%v body=%s", resp.StatusCode, err, string(resp.Body))
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts (11159 retry), got %d", attempts.Load())
	}
	if !strings.Contains(string(resp.Body), `"text":"ok"`) {
		t.Fatalf("unexpected collapsed anthropic body: %s", string(resp.Body))
	}
}
