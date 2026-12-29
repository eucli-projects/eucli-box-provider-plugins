package openai

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

type mockSIWCEnv struct {
	t      *testing.T
	key    *rsa.PrivateKey
	kid    string
	server *httptest.Server

	mu                    sync.Mutex
	codeToUser            map[string]mockUser
	refreshCount          atomic.Int32
	refreshErrCode        string
	revokedTokens         []string
	lastResponsesHeaders  http.Header
	lastResponsesBody     map[string]any
	responsesAuthSeen     []string
	responsesStatusByAuth map[string]int
	responsesBodyByAuth   map[string]string
	modelsAuthSeen        []string
}

type mockUser struct {
	sub          string
	email        string
	name         string
	accessToken  string
	refreshToken string
	expiresIn    int64
}

func newMockSIWCEnv(t *testing.T) *mockSIWCEnv {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	env := &mockSIWCEnv{
		t:                     t,
		key:                   priv,
		kid:                   "test-kid-1",
		codeToUser:            map[string]mockUser{},
		responsesStatusByAuth: map[string]int{},
		responsesBodyByAuth:   map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", env.handleDiscovery)
	mux.HandleFunc("/jwks.json", env.handleJWKS)
	mux.HandleFunc("/oauth/token", env.handleToken)
	mux.HandleFunc("/oauth/revoke", env.handleRevoke)
	mux.HandleFunc("/v1/models", env.handleModels)
	mux.HandleFunc("/v1/responses", env.handleResponses)
	env.server = httptest.NewServer(mux)
	t.Cleanup(env.server.Close)
	return env
}

func (e *mockSIWCEnv) signIDToken(clientID string, nonce string, u mockUser, now time.Time) string {
	headerBytes, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": e.kid})
	claims := map[string]any{
		"iss":   e.server.URL,
		"sub":   u.sub,
		"aud":   clientID,
		"azp":   clientID,
		"iat":   now.Unix() - 10,
		"exp":   now.Unix() + 3600,
		"name":  u.name,
		"email": u.email,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payloadBytes, _ := json.Marshal(claims)
	seg0 := base64.RawURLEncoding.EncodeToString(headerBytes)
	seg1 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(seg0 + "." + seg1))
	sig, err := rsa.SignPKCS1v15(rand.Reader, e.key, crypto.SHA256, digest[:])
	if err != nil {
		e.t.Fatalf("sign jwt: %v", err)
	}
	return seg0 + "." + seg1 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (e *mockSIWCEnv) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                 e.server.URL,
		"authorization_endpoint": e.server.URL + "/oauth/authorize",
		"token_endpoint":         e.server.URL + "/oauth/token",
		"revocation_endpoint":    e.server.URL + "/oauth/revoke",
		"jwks_uri":               e.server.URL + "/jwks.json",
	})
}

func (e *mockSIWCEnv) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := e.key.PublicKey
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"kid": e.kid,
				"alg": "RS256",
				"use": "sig",
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	})
}

func (e *mockSIWCEnv) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	grant := r.Form.Get("grant_type")
	clientID := r.Form.Get("client_id")
	w.Header().Set("Content-Type", "application/json")

	switch grant {
	case "authorization_code":
		code := r.Form.Get("code")
		e.mu.Lock()
		u, ok := e.codeToUser[code]
		e.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		nonce := ""
		if idx := strings.Index(code, "|nonce:"); idx >= 0 {
			nonce = code[idx+len("|nonce:"):]
		}
		expiresIn := u.expiresIn
		if expiresIn <= 0 {
			expiresIn = 3600
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  u.accessToken,
			"refresh_token": u.refreshToken,
			"id_token":      e.signIDToken(clientID, nonce, u, time.Now()),
			"token_type":    "Bearer",
			"expires_in":    expiresIn,
			"scope":         oauthScopes,
		})
	case "refresh_token":
		e.refreshCount.Add(1)
		e.mu.Lock()
		errCode := e.refreshErrCode
		e.mu.Unlock()
		if errCode != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": errCode})
			return
		}
		oldRefresh := r.Form.Get("refresh_token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "refreshed-access-" + oldRefresh,
			"refresh_token": "refreshed-rt-" + oldRefresh,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	default:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "unsupported_grant_type"})
	}
}

func (e *mockSIWCEnv) handleRevoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	e.mu.Lock()
	e.revokedTokens = append(e.revokedTokens, r.Form.Get("token"))
	e.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (e *mockSIWCEnv) handleModels(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.modelsAuthSeen = append(e.modelsAuthSeen, r.Header.Get("Authorization"))
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"models": []map[string]any{
			{
				"slug":                       "gpt-5.4",
				"display_name":               "GPT-5.4",
				"visibility":                 "list",
				"default_reasoning_level":    "medium",
				"supported_reasoning_levels": []map[string]any{{"effort": "low"}, {"effort": "medium"}, {"effort": "high"}},
			},
			{
				"slug":         "internal-hidden",
				"display_name": "Hidden",
				"visibility":   "hide",
			},
			{
				"slug":         "gpt-5.3-codex",
				"display_name": "GPT-5.3 Codex",
				"visibility":   "list",
			},
		},
	})
}

func (e *mockSIWCEnv) handleResponses(w http.ResponseWriter, r *http.Request) {
	rawBody, _ := io.ReadAll(r.Body)
	var parsed map[string]any
	_ = json.Unmarshal(rawBody, &parsed)
	auth := r.Header.Get("Authorization")

	e.mu.Lock()
	e.lastResponsesHeaders = r.Header.Clone()
	e.lastResponsesBody = parsed
	e.responsesAuthSeen = append(e.responsesAuthSeen, auth)
	status := e.responsesStatusByAuth[auth]
	body := e.responsesBodyByAuth[auth]
	e.mu.Unlock()

	if status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if body != "" {
		_, _ = io.WriteString(w, body)
		return
	}
	_, _ = io.WriteString(w, sampleResponsesSSE())
}

func sampleResponsesSSE() string {
	return strings.Join([]string{
		`event: response.created`,
		`data: {"type":"response.created","response":{"id":"resp_test_1","model":"gpt-5.4"}}`,
		``,
		`event: response.reasoning_summary_text.delta`,
		`data: {"type":"response.reasoning_summary_text.delta","delta":"先分析问题"}`,
		``,
		`event: response.output_item.done`,
		`data: {"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","encrypted_content":"enc_blob_123"}}`,
		``,
		`event: response.output_text.delta`,
		`data: {"type":"response.output_text.delta","delta":"你好，"}`,
		``,
		`event: response.output_text.delta`,
		`data: {"type":"response.output_text.delta","delta":"世界！"}`,
		``,
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","output_index":1,"item":{"id":"fc_item_1","type":"function_call","call_id":"call_weather_1","name":"get_weather"}}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_item_1","output_index":1,"delta":"{\"city\":\"Tokyo\"}"}`,
		``,
		`event: response.completed`,
		`data: {"type":"response.completed","response":{"id":"resp_test_1","model":"gpt-5.4","usage":{"input_tokens":120,"output_tokens":45,"total_tokens":165,"input_tokens_details":{"cached_tokens":80}}}}`,
		``,
	}, "\n") + "\n"
}

func completeBrowserLoginForTest(t *testing.T, driver *Driver, env *mockSIWCEnv, inst protocol.InstanceContext, codePrefix string, clientID string, u mockUser) (protocol.AuthResult, *url.URL) {
	t.Helper()
	ctx := context.Background()
	started, err := driver.AuthStart(ctx, inst, authMethodChatGPTOAuth, nil)
	if err != nil {
		t.Fatalf("AuthStart: %v", err)
	}
	if started.Status != "pending" || started.VerificationURL == "" || started.AuthSessionID == "" {
		t.Fatalf("unexpected AuthStart result: %+v", started)
	}
	authURL, err := url.Parse(started.VerificationURL)
	if err != nil {
		t.Fatalf("parse VerificationURL: %v", err)
	}
	q := authURL.Query()
	code := codePrefix + "|nonce:" + q.Get("nonce")
	env.mu.Lock()
	env.codeToUser[code] = u
	env.mu.Unlock()

	cbURL, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		t.Fatalf("parse redirect_uri: %v", err)
	}
	cbQ := cbURL.Query()
	cbQ.Set("code", code)
	cbQ.Set("state", q.Get("state"))
	cbQ.Set("client_id", clientID)
	cbURL.RawQuery = cbQ.Encode()

	resp, err := http.Get(cbURL.String())
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback HTTP status = %d", resp.StatusCode)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		polled, err := driver.AuthPoll(ctx, inst, started.AuthSessionID)
		if err != nil {
			t.Fatalf("AuthPoll: %v", err)
		}
		if polled.Status == "completed" {
			return polled, authURL
		}
		if polled.Status == "failed" || polled.Status == "expired" {
			t.Fatalf("AuthPoll terminal failure: %+v", polled)
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("AuthPoll did not complete before deadline")
	return protocol.AuthResult{}, authURL
}

func TestMultiAccountLoginSwitchAndLogout(t *testing.T) {
	env := newMockSIWCEnv(t)
	driver := NewDriver(Options{
		IssuerURL:  env.server.URL,
		APIBaseURL: env.server.URL + "/v1",
		HTTPClient: env.server.Client(),
	})
	defer driver.Close()

	inst := protocol.InstanceContext{
		InstanceID:      "openai-provider-1",
		InstanceDataDir: t.TempDir(),
	}

	// 1. 登录账号 A：自动成为当前生效账号。
	resA, urlA := completeBrowserLoginForTest(t, driver, env, inst, "code-a", "oaiapp_alpha", mockUser{
		sub:          "sub-alice",
		email:        "alice@example.com",
		name:         "Alice",
		accessToken:  "tok-alice-1",
		refreshToken: "rt-alice-1",
	})
	if urlA.Query().Get("client_id") != dynamicAgentClientID || urlA.Query().Get("prompt") != "" {
		t.Fatalf("unexpected first auth URL params: %s", urlA.RawQuery)
	}
	if !resA.Authenticated || len(resA.Accounts) != 1 || resA.ActiveAccountID == "" {
		t.Fatalf("expected Account A active, got %+v", resA)
	}
	acctAID := resA.ActiveAccountID

	// 校验凭据落盘格式（Windows 下为 DPAPI 加密，明文令牌绝不能出现在磁盘文件里）。
	diskRaw, err := os.ReadFile(accountsFilePath(inst.InstanceDataDir))
	if err != nil {
		t.Fatalf("read accounts.enc: %v", err)
	}
	if runtime.GOOS == "windows" && strings.Contains(string(diskRaw), "tok-alice-1") {
		t.Fatalf("expected DPAPI encrypted file on Windows, found plaintext token")
	}

	// 2. 添加账号 B：auth URL 携带 prompt=login，且不抢占账号 A 的生效状态。
	resB, urlB := completeBrowserLoginForTest(t, driver, env, inst, "code-b", "oaiapp_beta", mockUser{
		sub:          "sub-bob",
		email:        "bob@example.com",
		name:         "Bob",
		accessToken:  "tok-bob-1",
		refreshToken: "rt-bob-1",
	})
	if urlB.Query().Get("prompt") != "login" {
		t.Fatalf("expected prompt=login when adding additional account, got %s", urlB.RawQuery)
	}
	if len(resB.Accounts) != 2 || resB.ActiveAccountID != acctAID {
		t.Fatalf("expected Account A to stay active with 2 accounts saved, got %+v", resB)
	}
	var acctBID string
	for _, a := range resB.Accounts {
		if a.ID != acctAID {
			acctBID = a.ID
		}
	}
	if acctBID == "" {
		t.Fatalf("missing Account B id")
	}

	// 3. 用相同 sub 重新登录账号 A：按 subject 去重更新，不产生第三条记录。
	resA2, _ := completeBrowserLoginForTest(t, driver, env, inst, "code-a2", "oaiapp_alpha2", mockUser{
		sub:          "sub-alice",
		email:        "alice@example.com",
		name:         "Alice Pro",
		accessToken:  "tok-alice-2",
		refreshToken: "rt-alice-2",
	})
	if len(resA2.Accounts) != 2 || resA2.ActiveAccountID != acctAID || resA2.AccountLabel != "Alice Pro" {
		t.Fatalf("expected deduplicated update for Account A, got %+v", resA2)
	}

	// 4. ListModels 使用当前生效账号 A，并过滤 visibility=list。
	ctx := context.Background()
	models, err := driver.ListModels(ctx, inst)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if len(models) != 2 || models[0].ID != "gpt-5.3-codex" || models[1].ID != "gpt-5.4" || !models[1].SupportsReasoning || models[1].DefaultReasoningEffort != "medium" {
		t.Fatalf("unexpected models: %+v", models)
	}
	env.mu.Lock()
	lastModelAuth := env.modelsAuthSeen[len(env.modelsAuthSeen)-1]
	env.mu.Unlock()
	if lastModelAuth != "Bearer tok-alice-2" {
		t.Fatalf("expected Account A token on ListModels, got %q", lastModelAuth)
	}

	// 5. 手动切换到账号 B，下一次对话请求立刻携带账号 B 令牌且不含组织/项目头。
	selRes, err := driver.AuthSelect(ctx, inst, acctBID)
	if err != nil {
		t.Fatalf("AuthSelect: %v", err)
	}
	if selRes.ActiveAccountID != acctBID || !selRes.Authenticated {
		t.Fatalf("unexpected AuthSelect result: %+v", selRes)
	}
	httpResp, err := driver.ExecuteHTTP(ctx, protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil || httpResp.StatusCode != http.StatusOK {
		t.Fatalf("ExecuteHTTP with Account B failed: status=%d err=%v body=%s", httpResp.StatusCode, err, string(httpResp.Body))
	}
	env.mu.Lock()
	seenAuth := env.lastResponsesHeaders.Get("Authorization")
	orgHeader := env.lastResponsesHeaders.Get("OpenAI-Organization")
	projHeader := env.lastResponsesHeaders.Get("OpenAI-Project")
	env.mu.Unlock()
	if seenAuth != "Bearer tok-bob-1" || orgHeader != "" || projHeader != "" {
		t.Fatalf("unexpected headers: auth=%q org=%q proj=%q", seenAuth, orgHeader, projHeader)
	}

	// 6. 单独退出当前生效账号 B：必须清空 ActiveAccountID，绝不静默切回账号 A！
	logoutB, err := driver.AuthLogout(ctx, inst, acctBID)
	if err != nil {
		t.Fatalf("AuthLogout(acctB): %v", err)
	}
	if logoutB.ActiveAccountID != "" || logoutB.Authenticated || len(logoutB.Accounts) != 1 || logoutB.Accounts[0].ID != acctAID {
		t.Fatalf("expected no active account after logging out active account B, got %+v", logoutB)
	}
	if _, err := driver.ExecuteHTTP(ctx, protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}`),
	}); err == nil || !strings.Contains(err.Error(), "手动") {
		t.Fatalf("expected explicit manual-select error when active account is cleared, got %v", err)
	}

	// 7. 全部退出：撤销剩余账号 A 令牌并清空账号列表。
	logoutAll, err := driver.AuthLogout(ctx, inst, "")
	if err != nil {
		t.Fatalf("AuthLogout(all): %v", err)
	}
	if len(logoutAll.Accounts) != 0 || logoutAll.Authenticated || logoutAll.ActiveAccountID != "" {
		t.Fatalf("expected empty state after full logout, got %+v", logoutAll)
	}
	env.mu.Lock()
	revoked := append([]string(nil), env.revokedTokens...)
	env.mu.Unlock()
	if len(revoked) != 2 || revoked[0] != "rt-bob-1" || revoked[1] != "rt-alice-2" {
		t.Fatalf("expected both refresh tokens revoked, got %+v", revoked)
	}
}

func TestActiveAccountLimitExceededNeverRotates(t *testing.T) {
	env := newMockSIWCEnv(t)
	env.mu.Lock()
	env.responsesStatusByAuth["Bearer tok-a"] = http.StatusTooManyRequests
	env.responsesBodyByAuth["Bearer tok-a"] = `{"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"Usage cap reached"}}`
	env.mu.Unlock()

	driver := NewDriver(Options{
		IssuerURL:  env.server.URL,
		APIBaseURL: env.server.URL + "/v1",
		HTTPClient: env.server.Client(),
	})
	defer driver.Close()

	inst := protocol.InstanceContext{InstanceID: "p-limit", InstanceDataDir: t.TempDir()}
	resA, _ := completeBrowserLoginForTest(t, driver, env, inst, "limit-a", "oaiapp_la", mockUser{
		sub: "sub-la", email: "la@example.com", name: "LimitA", accessToken: "tok-a", refreshToken: "rt-a",
	})
	_, _ = completeBrowserLoginForTest(t, driver, env, inst, "limit-b", "oaiapp_lb", mockUser{
		sub: "sub-lb", email: "lb@example.com", name: "StandbyB", accessToken: "tok-b", refreshToken: "rt-b",
	})

	resp, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hello"}]}`),
	})
	if err != nil {
		t.Fatalf("ExecuteHTTP error: %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d body=%s", resp.StatusCode, string(resp.Body))
	}
	if !strings.Contains(string(resp.Body), "手动切换") || !strings.Contains(string(resp.Body), "LimitA") {
		t.Fatalf("expected friendly Chinese guidance referencing active account, got %s", string(resp.Body))
	}

	env.mu.Lock()
	seen := append([]string(nil), env.responsesAuthSeen...)
	env.mu.Unlock()
	if len(seen) != 1 || seen[0] != "Bearer tok-a" {
		t.Fatalf("must NEVER rotate to standby account B on 429; seen=%+v", seen)
	}
	status, err := driver.AuthStatus(context.Background(), inst)
	if err != nil || status.ActiveAccountID != resA.ActiveAccountID {
		t.Fatalf("active account must remain unchanged after 429; status=%+v err=%v", status, err)
	}
}

func TestConcurrentSingleflightRefreshAndTerminalReauth(t *testing.T) {
	env := newMockSIWCEnv(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	driver := NewDriver(Options{
		IssuerURL:  env.server.URL,
		APIBaseURL: env.server.URL + "/v1",
		HTTPClient: env.server.Client(),
		Now:        func() time.Time { return now },
	})
	defer driver.Close()

	inst := protocol.InstanceContext{InstanceID: "p-refresh", InstanceDataDir: t.TempDir()}
	// 写入一个已进入续期窗口（30 秒后过期）的生效账号。
	seed := &StoredState{
		Version:         storeStateVersion,
		ActiveAccountID: "acct-stale",
		Accounts: []StoredAccount{
			{
				ID:           "acct-stale",
				Subject:      "sub-stale",
				ClientID:     "oaiapp_stale",
				Label:        "StaleUser",
				MethodID:     authMethodChatGPTOAuth,
				AccessToken:  "old-access",
				RefreshToken: "old-rt",
				ExpiresAt:    now.Add(30 * time.Second).UnixMilli(),
			},
			{
				ID:           "acct-standby",
				Subject:      "sub-standby",
				ClientID:     "oaiapp_standby",
				Label:        "StandbyUser",
				MethodID:     authMethodChatGPTOAuth,
				AccessToken:  "standby-access",
				RefreshToken: "standby-rt",
				ExpiresAt:    now.Add(2 * time.Hour).UnixMilli(),
			},
		},
	}
	if err := driver.writeState(inst.InstanceDataDir, seed); err != nil {
		t.Fatalf("writeState: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := driver.ListModels(context.Background(), inst)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ListModels failed: %v", err)
		}
	}
	if got := env.refreshCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 singleflight refresh across 8 concurrent calls, got %d", got)
	}

	// 强制模拟上游 401 且刷新返回 invalid_grant -> 仅把当前账号标为 needsReauth，绝不切换到备用账号。
	env.mu.Lock()
	env.responsesStatusByAuth["Bearer refreshed-access-old-rt"] = http.StatusUnauthorized
	env.responsesBodyByAuth["Bearer refreshed-access-old-rt"] = `{"error":{"code":"invalid_token","message":"expired"}}`
	env.refreshErrCode = "invalid_grant"
	env.mu.Unlock()

	_, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"ping"}]}`),
	})
	if err == nil {
		t.Fatalf("expected error on terminal refresh failure")
	}
	st, err := driver.AuthStatus(context.Background(), inst)
	if err != nil {
		t.Fatalf("AuthStatus: %v", err)
	}
	if st.ActiveAccountID != "acct-stale" || !st.NeedsReauth || st.Authenticated {
		t.Fatalf("expected acct-stale marked NeedsReauth without rotating, got %+v", st)
	}
}

type recordingStreamWriter struct {
	statusCode int
	headers    map[string][]string
	chunks     [][]byte
}

func (r *recordingStreamWriter) SendHead(statusCode int, headers map[string][]string) error {
	r.statusCode = statusCode
	r.headers = headers
	return nil
}

func (r *recordingStreamWriter) SendChunk(data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	r.chunks = append(r.chunks, cp)
	return nil
}

func TestRequestTranslationAndStreamingAndNonStreamCollapse(t *testing.T) {
	env := newMockSIWCEnv(t)
	driver := NewDriver(Options{
		IssuerURL:  env.server.URL,
		APIBaseURL: env.server.URL + "/v1",
		HTTPClient: env.server.Client(),
	})
	defer driver.Close()

	inst := protocol.InstanceContext{InstanceID: "p-stream", InstanceDataDir: t.TempDir()}
	_, _ = completeBrowserLoginForTest(t, driver, env, inst, "stream-a", "oaiapp_sa", mockUser{
		sub: "sub-sa", email: "sa@example.com", name: "StreamA", accessToken: "tok-stream", refreshToken: "rt-stream",
	})

	chatReqBody := `{
		"model": "gpt-5.4",
		"stream": true,
		"temperature": 0.7,
		"top_p": 0.9,
		"max_tokens": 1024,
		"stop": ["END"],
		"stream_options": {"include_usage": true},
		"metadata": {"trace": "1"},
		"user": "u1",
		"reasoning_effort": "max",
		"messages": [
			{"role": "system", "content": "sys prompt"},
			{"role": "developer", "content": "dev prompt"},
			{"role": "user", "content": [
				{"type": "text", "text": "看图说话"},
				{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA", "detail": "high"}}
			]},
			{
				"role": "assistant",
				"content": "思考结果",
				"reasoning_content": "先前摘要",
				"reasoning": {"encrypted_content": "prev_enc_blob"},
				"tool_calls": [{"id": "call_prev", "type": "function", "function": {"name": "lookup", "arguments": "{\"q\":\"x\"}"}}]
			},
			{"role": "tool", "tool_call_id": "call_prev", "content": "ok"}
		],
		"tools": [{"type": "function", "function": {"name": "get_weather", "description": "desc", "parameters": {"type": "object"}}}],
		"tool_choice": {"type": "function", "function": {"name": "get_weather"}}
	}`

	sw := &recordingStreamWriter{}
	if err := driver.ExecuteHTTPStream(context.Background(), protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Stream:   true,
		Body:     []byte(chatReqBody),
	}, sw); err != nil {
		t.Fatalf("ExecuteHTTPStream: %v", err)
	}
	if sw.statusCode != http.StatusOK {
		t.Fatalf("expected 200 head, got %d", sw.statusCode)
	}

	// 校验发往 /v1/responses 的请求体完全符合 SIWC 规范。
	env.mu.Lock()
	sentBody := env.lastResponsesBody
	env.mu.Unlock()
	if sentBody["store"] != false || sentBody["stream"] != true {
		t.Fatalf("store=false & stream=true must be enforced: %+v", sentBody)
	}
	if sentBody["instructions"] != "sys prompt\n\ndev prompt" {
		t.Fatalf("unexpected instructions: %+v", sentBody["instructions"])
	}
	for _, forbidden := range []string{"temperature", "top_p", "max_tokens", "max_output_tokens", "stop", "stream_options", "metadata", "user"} {
		if _, exists := sentBody[forbidden]; exists {
			t.Fatalf("forbidden SIWC field %q leaked into /v1/responses request", forbidden)
		}
	}
	reasoningObj, _ := sentBody["reasoning"].(map[string]any)
	if reasoningObj["effort"] != "xhigh" || reasoningObj["summary"] != "auto" {
		t.Fatalf("unexpected reasoning config: %+v", sentBody["reasoning"])
	}
	toolChoiceObj, _ := sentBody["tool_choice"].(map[string]any)
	if toolChoiceObj["type"] != "function" || toolChoiceObj["name"] != "get_weather" {
		t.Fatalf("unexpected flattened tool_choice: %+v", sentBody["tool_choice"])
	}

	// 校验流式 SSE 输出包含推理、加密体、正文、工具调用、用量与 [DONE]。
	var fullSSE strings.Builder
	for _, c := range sw.chunks {
		fullSSE.Write(c)
	}
	sseStr := fullSSE.String()
	for _, want := range []string{
		`"reasoning_content":"先分析问题"`,
		`"encrypted_content":"enc_blob_123"`,
		`"content":"你好，"`,
		`"content":"世界！"`,
		`"name":"get_weather"`,
		`"cached_tokens":80`,
		`data: [DONE]`,
	} {
		if !strings.Contains(sseStr, want) {
			t.Fatalf("SSE output missing %s:\n%s", want, sseStr)
		}
	}

	// 校验非流式折叠 JSON。
	nonStream, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil || nonStream.StatusCode != http.StatusOK {
		t.Fatalf("ExecuteHTTP non-stream failed: status=%d err=%v", nonStream.StatusCode, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(nonStream.Body, &parsed); err != nil {
		t.Fatalf("unmarshal collapsed JSON: %v", err)
	}
	choices := parsed["choices"].([]any)
	choice0 := choices[0].(map[string]any)
	msg := choice0["message"].(map[string]any)
	if msg["content"] != "你好，世界！" || msg["reasoning_content"] != "先分析问题" || choice0["finish_reason"] != "tool_calls" {
		t.Fatalf("unexpected collapsed message: %+v", choice0)
	}

	// 校验流内失败事件（response.failed）发出 error 帧且不伪造 [DONE]。
	env.mu.Lock()
	env.responsesBodyByAuth["Bearer tok-stream"] = "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"subscription_sharing_usage_limit_exceeded\",\"message\":\"cap\"}}}\n\n"
	env.mu.Unlock()
	swFail := &recordingStreamWriter{}
	if err := driver.ExecuteHTTPStream(context.Background(), protocol.HTTPRequest{
		Instance: inst,
		ModelID:  "gpt-5.4",
		Stream:   true,
		Body:     []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}`),
	}, swFail); err != nil {
		t.Fatalf("ExecuteHTTPStream on failed event: %v", err)
	}
	var failSSE strings.Builder
	for _, c := range swFail.chunks {
		failSSE.Write(c)
	}
	if !strings.Contains(failSSE.String(), `"error"`) || strings.Contains(failSSE.String(), `[DONE]`) {
		t.Fatalf("expected stream error frame without [DONE], got:\n%s", failSSE.String())
	}
}

func TestProtocolServeEndToEnd(t *testing.T) {
	env := newMockSIWCEnv(t)
	driver := NewDriver(Options{
		IssuerURL:  env.server.URL,
		APIBaseURL: env.server.URL + "/v1",
		HTTPClient: env.server.Client(),
	})
	dataDir := t.TempDir()
	seed := &StoredState{
		Version:         storeStateVersion,
		ActiveAccountID: "acct-1",
		Accounts: []StoredAccount{
			{ID: "acct-1", Subject: "sub-1", ClientID: "oaiapp_1", Label: "One", AccessToken: "t1", RefreshToken: "r1", ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
			{ID: "acct-2", Subject: "sub-2", ClientID: "oaiapp_2", Label: "Two", AccessToken: "t2", RefreshToken: "r2", ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
		},
	}
	if err := driver.writeState(dataDir, seed); err != nil {
		t.Fatalf("writeState: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := protocol.ServeStreams(inR, outW, protocol.ServeOptions{
			PluginID:  "openai-chatgpt",
			Protocols: []string{"openai"},
			Driver:    driver,
		})
		_ = outW.Close()
		done <- err
	}()

	enc := json.NewEncoder(inW)
	replies := make(chan protocol.Message, 16)
	readErr := make(chan error, 1)
	go func() {
		dec := json.NewDecoder(outR)
		for {
			var reply protocol.Message
			if err := dec.Decode(&reply); err != nil {
				readErr <- err
				close(replies)
				return
			}
			replies <- reply
		}
	}()

	sendAndRecv := func(msg protocol.Message) protocol.Message {
		t.Helper()
		msg.ProtocolVersion = 1
		if err := enc.Encode(msg); err != nil {
			t.Fatalf("encode %s: %v", msg.Type, err)
		}
		select {
		case reply, ok := <-replies:
			if !ok {
				t.Fatalf("replies channel closed early while waiting for %s (err=%v)", msg.Type, <-readErr)
			}
			return reply
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for reply to %s", msg.Type)
			return protocol.Message{}
		}
	}

	ready := sendAndRecv(protocol.Message{Type: protocol.MessageHello, PluginID: "openai-chatgpt"})
	if ready.Type != protocol.MessageReady || ready.PluginID != "openai-chatgpt" {
		t.Fatalf("unexpected ready: %+v", ready)
	}
	stReply := sendAndRecv(protocol.Message{Type: protocol.MessageAuthStatus, RequestID: "r1", InstanceID: "i1", InstanceDataDir: dataDir})
	if stReply.Status != protocol.StatusSuccess || stReply.Auth == nil || stReply.Auth.ActiveAccountID != "acct-1" || len(stReply.Auth.Accounts) != 2 {
		t.Fatalf("unexpected auth_status reply: %+v", stReply)
	}
	selReply := sendAndRecv(protocol.Message{Type: protocol.MessageAuthSelect, RequestID: "r2", InstanceID: "i1", InstanceDataDir: dataDir, AccountID: "acct-2"})
	if selReply.Status != protocol.StatusSuccess || selReply.Auth == nil || selReply.Auth.ActiveAccountID != "acct-2" {
		t.Fatalf("unexpected auth_select reply: %+v", selReply)
	}
	logoutReply := sendAndRecv(protocol.Message{Type: protocol.MessageAuthLogout, RequestID: "r3", InstanceID: "i1", InstanceDataDir: dataDir, AccountID: "acct-2"})
	if logoutReply.Status != protocol.StatusSuccess || logoutReply.Auth == nil || logoutReply.Auth.ActiveAccountID != "" || len(logoutReply.Auth.Accounts) != 1 {
		t.Fatalf("unexpected auth_logout reply: %+v", logoutReply)
	}

	_ = enc.Encode(protocol.Message{ProtocolVersion: 1, Type: protocol.MessageStop})
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeStreams: %v", err)
	}
}
