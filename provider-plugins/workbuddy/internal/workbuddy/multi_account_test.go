package workbuddy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

func seedMultiAccounts(t *testing.T, dir string, accts ...Account) []string {
	t.Helper()
	store := &AccountStore{Version: accountStoreVersion}
	ids := make([]string, 0, len(accts))
	for _, acct := range accts {
		ids = append(ids, store.upsertAccount(acct))
	}
	if err := writeAccountStore(dir, store); err != nil {
		t.Fatalf("writeAccountStore: %v", err)
	}
	return ids
}

func makeTestChatBody(model string) []byte {
	raw, _ := json.Marshal(map[string]any{
		"model":    model,
		"stream":   false,
		"messages": []any{map[string]any{"role": "user", "content": "hello"}},
	})
	return raw
}

func writeOKStreamReply(w http.ResponseWriter, model, text string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(
		`data: {"id":"wb-ok","model":"` + model + `","choices":[{"index":0,"delta":{"role":"assistant","content":"` + text + `"},"finish_reason":"stop"}]}` + "\n\n" +
			"data: [DONE]\n\n",
	))
}

func TestLegacyV1SingleAccountReadCompatibility(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"source":"browser","edition":"china","access":"tok-legacy-1","refresh":"ref-legacy-1","uid":"u-legacy","accountLabel":"LegacyUser"}`
	if err := os.WriteFile(authFilePath(dir), []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy auth.json: %v", err)
	}

	driver := NewDriver(Options{})
	inst := protocol.InstanceContext{InstanceID: "p-legacy", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china"}}
	status, err := driver.AuthStatus(context.Background(), inst)
	if err != nil {
		t.Fatalf("AuthStatus() err = %v", err)
	}
	if !status.Authenticated || status.AccountLabel != "LegacyUser" || len(status.Accounts) != 1 || status.ActiveAccountID == "" {
		t.Fatalf("legacy v1 auth not smoothly adapted: %#v", status)
	}
	if !status.Accounts[0].Active || status.Accounts[0].ID != status.ActiveAccountID {
		t.Fatalf("expected legacy account marked active: %#v", status.Accounts[0])
	}
}

func TestMultiAccountLoginDedupeSelectTargetedLogoutAndProtocolServe(t *testing.T) {
	var stateSeq atomic.Int32
	tokenByState := map[string]string{
		"st-1": `{"code":0,"data":{"accessToken":"acc-a1","refreshToken":"ref-a1","expiresIn":3600,"refreshExpiresIn":86400}}`,
		"st-2": `{"code":0,"data":{"accessToken":"acc-b1","refreshToken":"ref-b1","expiresIn":3600,"refreshExpiresIn":86400}}`,
		"st-3": `{"code":0,"data":{"accessToken":"acc-a2","refreshToken":"ref-a2","expiresIn":3600,"refreshExpiresIn":86400}}`,
	}
	whoByState := map[string]string{
		"st-1": `{"code":0,"data":{"uid":"u-alice","nickname":"Alice","type":"personal"}}`,
		"st-2": `{"code":0,"data":{"uid":"u-bob","nickname":"Bob","type":"personal"}}`,
		"st-3": `{"code":0,"data":{"uid":"u-alice","nickname":"Alice New","type":"personal"}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/plugin/auth/state":
			n := stateSeq.Add(1)
			st := "st-" + strconv.FormatInt(int64(n), 10)
			_, _ = w.Write([]byte(`{"code":0,"data":{"state":"` + st + `","authUrl":"https://copilot.tencent.com/login"}}`))
		case "/v2/plugin/auth/token":
			_, _ = w.Write([]byte(tokenByState[r.URL.Query().Get("state")]))
		case "/v2/plugin/login/account":
			_, _ = w.Write([]byte(whoByState[r.URL.Query().Get("state")]))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	defer driver.Close()
	dir := t.TempDir()
	inst := protocol.InstanceContext{InstanceID: "p-multi", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china"}}
	ctx := context.Background()

	loginBrowser := func() protocol.AuthResult {
		t.Helper()
		s, err := driver.AuthStart(ctx, inst, "browser", nil)
		if err != nil || s.Status != "pending" {
			t.Fatalf("AuthStart: %#v err=%v", s, err)
		}
		res, err := driver.AuthPoll(ctx, inst, s.AuthSessionID)
		if err != nil || res.Status != "completed" {
			t.Fatalf("AuthPoll: %#v err=%v", res, err)
		}
		return res
	}

	// 1. 登录 Alice -> 自动成为首选生效号
	resA := loginBrowser()
	if len(resA.Accounts) != 1 || !resA.Authenticated || resA.AccountLabel != "Alice" {
		t.Fatalf("resA = %#v", resA)
	}
	aliceID := resA.ActiveAccountID

	// 2. 登录 Bob -> 池子变为 2 个号，不抢占 Alice 的首选状态
	resB := loginBrowser()
	if len(resB.Accounts) != 2 || resB.ActiveAccountID != aliceID {
		t.Fatalf("resB = %#v", resB)
	}
	bobID := resB.Accounts[1].ID

	// 3. 同一实例再混存一个 API Key 账号（动态拼接合成测试串，避免静态扫描误报）
	resK, err := driver.AuthStart(ctx, inst, "api_key", map[string]any{"apiKey": "wbtest_" + "alpha_001"})
	if err != nil || len(resK.Accounts) != 3 || resK.ActiveAccountID != aliceID {
		t.Fatalf("resK = %#v err=%v", resK, err)
	}
	keyID := resK.Accounts[2].ID

	// 4. 重复登录 Alice -> 按 UID 去重原地更新，不产生第 4 个账号
	resA2 := loginBrowser()
	if len(resA2.Accounts) != 3 || resA2.Accounts[0].Label != "Alice New" {
		t.Fatalf("expected deduplicated update for Alice, got %#v", resA2)
	}

	// 5. 经由真实协议流验证 auth_select 与单号 auth_logout
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := protocol.ServeStreams(inR, outW, protocol.ServeOptions{
			PluginID:  "workbuddy",
			Protocols: []string{"openai", "anthropic_latest"},
			Driver:    driver,
		})
		_ = outW.Close()
		done <- err
	}()
	enc := json.NewEncoder(inW)
	dec := json.NewDecoder(outR)

	if err := enc.Encode(protocol.Message{ProtocolVersion: protocol.ProtocolVersion, Type: protocol.MessageHello, PluginID: "workbuddy"}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	var ready protocol.Message
	if err := dec.Decode(&ready); err != nil || ready.Type != protocol.MessageReady {
		t.Fatalf("ready = %#v err=%v", ready, err)
	}

	// auth_select -> 切到 Bob
	_ = enc.Encode(protocol.Message{
		ProtocolVersion: protocol.ProtocolVersion,
		Type:            protocol.MessageAuthSelect,
		RequestID:       "req-sel",
		InstanceID:      inst.InstanceID,
		InstanceDataDir: dir,
		InstanceConfig:  inst.InstanceConfig,
		AccountID:       bobID,
	})
	var selReply protocol.Message
	if err := dec.Decode(&selReply); err != nil || selReply.Status != protocol.StatusSuccess || selReply.Auth == nil || selReply.Auth.ActiveAccountID != bobID {
		t.Fatalf("auth_select reply = %#v err=%v", selReply, err)
	}

	// auth_logout(bobID) -> 仅移除 Bob，自动顺延首选到 Alice，剩余 2 个号
	_ = enc.Encode(protocol.Message{
		ProtocolVersion: protocol.ProtocolVersion,
		Type:            protocol.MessageAuthLogout,
		RequestID:       "req-lo-one",
		InstanceID:      inst.InstanceID,
		InstanceDataDir: dir,
		InstanceConfig:  inst.InstanceConfig,
		AccountID:       bobID,
	})
	var loOneReply protocol.Message
	if err := dec.Decode(&loOneReply); err != nil || loOneReply.Status != protocol.StatusSuccess || loOneReply.Auth == nil || len(loOneReply.Auth.Accounts) != 2 || loOneReply.Auth.ActiveAccountID != aliceID {
		t.Fatalf("targeted auth_logout reply = %#v err=%v", loOneReply, err)
	}
	if loOneReply.Auth.Accounts[1].ID != keyID {
		t.Fatalf("expected key account retained, got %#v", loOneReply.Auth.Accounts)
	}

	// auth_logout("") -> 清空全部账号
	_ = enc.Encode(protocol.Message{
		ProtocolVersion: protocol.ProtocolVersion,
		Type:            protocol.MessageAuthLogout,
		RequestID:       "req-lo-all",
		InstanceID:      inst.InstanceID,
		InstanceDataDir: dir,
		InstanceConfig:  inst.InstanceConfig,
	})
	var loAllReply protocol.Message
	if err := dec.Decode(&loAllReply); err != nil || loAllReply.Status != protocol.StatusSuccess || loAllReply.Auth == nil || loAllReply.Auth.Authenticated || len(loAllReply.Auth.Accounts) != 0 {
		t.Fatalf("full auth_logout reply = %#v err=%v", loAllReply, err)
	}

	_ = enc.Encode(protocol.Message{ProtocolVersion: protocol.ProtocolVersion, Type: protocol.MessageStop})
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeStreams exit err = %v", err)
	}
}

func TestThreeRoutingModesSequentialRandomAndFailover(t *testing.T) {
	var mu sync.Mutex
	var seen []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/config":
			_, _ = w.Write([]byte(`{"code":0,"data":{"agents":[{"name":"cli","models":["deepseek-v4.1-flash"]}],"models":[{"id":"deepseek-v4.1-flash","name":"DeepSeek","credits":0}]}}`))
		case "/v2/chat/completions":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			mu.Lock()
			seen = append(seen, tok)
			mu.Unlock()
			writeOKStreamReply(w, "deepseek-v4.1-flash", "reply-"+tok)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	ids := seedMultiAccounts(t, dir,
		Account{Source: "key", Edition: "china", Access: "tok-A", UID: "uA", AccountLabel: "AccountA"},
		Account{Source: "key", Edition: "china", Access: "tok-B", UID: "uB", AccountLabel: "AccountB"},
		Account{Source: "key", Edition: "china", Access: "tok-C", UID: "uC", AccountLabel: "AccountC"},
	)

	// 1. 顺序发送（默认模式）：6 次请求严格按 A, B, C, A, B, C 轮流发送
	driverSeq := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	instSeq := protocol.InstanceContext{InstanceID: "p-seq", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "accountRoutingMode": "sequential"}}
	for range 6 {
		resp, err := driverSeq.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
			Instance: instSeq, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("sequential call failed: status=%d err=%v", resp.StatusCode, err)
		}
	}
	wantSeq := []string{"tok-A", "tok-B", "tok-C", "tok-A", "tok-B", "tok-C"}
	if strings.Join(seen, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("sequential order = %v, want %v", seen, wantSeq)
	}

	// 2. 随机发送：注入确定性伪随机函数，验证不同请求按随机洗牌结果落到不同账号
	seen = nil
	randCalls := 0
	// Fisher-Yates (n=3: i=2 then i=1):
	// req1: j=2, j=1 -> [A,B,C] (first=A)
	// req2: j=0, j=1 -> swap(2,0)=[C,B,A], swap(1,1)=[C,B,A] (first=C)
	// req3: j=1, j=0 -> swap(2,1)=[A,C,B], swap(1,0)=[C,A,B] (first=C)
	// req4: j=2, j=0 -> swap(2,2)=[A,B,C], swap(1,0)=[B,A,C] (first=B)
	randSeq := []int{2, 1, 0, 1, 1, 0, 2, 0}
	driverRand := NewDriver(Options{
		ChinaEndpoint: srv.URL,
		HTTPClient:    srv.Client(),
		RandIntn: func(n int) int {
			v := randSeq[randCalls%len(randSeq)]
			randCalls++
			return v % n
		},
	})
	instRand := protocol.InstanceContext{InstanceID: "p-rand", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "accountRoutingMode": "random"}}
	for range 4 {
		resp, err := driverRand.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
			Instance: instRand, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("random call failed: status=%d err=%v", resp.StatusCode, err)
		}
	}
	wantRand := []string{"tok-A", "tok-C", "tok-C", "tok-B"}
	if strings.Join(seen, ",") != strings.Join(wantRand, ",") {
		t.Fatalf("random picks = %v, want %v", seen, wantRand)
	}

	// 3. 故障自动切换模式：健康时始终走当前首选生效号，切换首选号后立刻改走新主号
	seen = nil
	driverFO := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	instFO := protocol.InstanceContext{InstanceID: "p-fo", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "accountRoutingMode": "failover"}}
	for range 2 {
		_, err := driverFO.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
			Instance: instFO, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
		})
		if err != nil {
			t.Fatalf("failover call 1..2 err = %v", err)
		}
	}
	if _, err := driverFO.AuthSelect(context.Background(), instFO, ids[1]); err != nil {
		t.Fatalf("AuthSelect(B): %v", err)
	}
	for range 2 {
		_, err := driverFO.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
			Instance: instFO, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
		})
		if err != nil {
			t.Fatalf("failover call 3..4 err = %v", err)
		}
	}
	wantFO := []string{"tok-A", "tok-A", "tok-B", "tok-B"}
	if strings.Join(seen, ",") != strings.Join(wantFO, ",") {
		t.Fatalf("failover sticky order = %v, want %v", seen, wantFO)
	}
}

func TestFailoverOn429Quota5xxAndRevokedAuthPlusCooldownRecovery(t *testing.T) {
	var mu sync.Mutex
	statusByTok := map[string]int{}
	bodyByTok := map[string]string{}
	retryAfterByTok := map[string]string{}
	var seen []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/config":
			_, _ = w.Write([]byte(`{"code":0,"data":{"agents":[{"name":"cli","models":["deepseek-v4.1-flash"]}],"models":[{"id":"deepseek-v4.1-flash","name":"DeepSeek","credits":0}]}}`))
		case "/v2/plugin/auth/token/refresh":
			// 模拟账号 D 刷新令牌彻底被吊销（12153）
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":12153,"msg":"refresh token revoked"}`))
		case "/v2/chat/completions":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			mu.Lock()
			seen = append(seen, tok)
			st := statusByTok[tok]
			bd := bodyByTok[tok]
			ra := retryAfterByTok[tok]
			mu.Unlock()
			if st != 0 {
				if ra != "" {
					w.Header().Set("Retry-After", ra)
				}
				if st == http.StatusUnauthorized {
					w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(st)
				_, _ = w.Write([]byte(bd))
				return
			}
			writeOKStreamReply(w, "deepseek-v4.1-flash", "ok-"+tok)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	clock := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	driver := NewDriver(Options{
		ChinaEndpoint: srv.URL,
		HTTPClient:    srv.Client(),
		Now:           func() time.Time { return clock },
	})
	dir := t.TempDir()
	ids := seedMultiAccounts(t, dir,
		Account{Source: "key", Edition: "china", Access: "tok-rate", UID: "u1", AccountLabel: "RateAcct"},
		Account{Source: "key", Edition: "china", Access: "tok-quota", UID: "u2", AccountLabel: "QuotaAcct"},
		Account{Source: "key", Edition: "china", Access: "tok-5xx", UID: "u3", AccountLabel: "ServerAcct"},
		Account{Source: "browser", Edition: "china", Access: "tok-dead", Refresh: "ref-dead", UID: "u4", AccountLabel: "DeadAcct"},
		Account{Source: "key", Edition: "china", Access: "tok-good", UID: "u5", AccountLabel: "GoodAcct"},
	)

	mu.Lock()
	statusByTok["tok-rate"] = http.StatusTooManyRequests
	retryAfterByTok["tok-rate"] = "45"
	bodyByTok["tok-rate"] = `{"error":{"message":"usage exceeds frequency limit"}}`
	statusByTok["tok-quota"] = http.StatusForbidden
	bodyByTok["tok-quota"] = `{"code":14018,"message":"Credits exhausted"}`
	statusByTok["tok-5xx"] = http.StatusServiceUnavailable
	bodyByTok["tok-5xx"] = `{"error":{"message":"upstream overloaded"}}`
	statusByTok["tok-dead"] = http.StatusUnauthorized
	bodyByTok["tok-dead"] = `{"error":{"message":"invalid token"}}`
	mu.Unlock()

	inst := protocol.InstanceContext{InstanceID: "p-failover", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "accountRoutingMode": "failover"}}
	sw := &captureStream{}
	if err := driver.ExecuteHTTPStream(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Stream: true, Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
	}, sw); err != nil {
		t.Fatalf("ExecuteHTTPStream failover err = %v", err)
	}
	if sw.statusCode != http.StatusOK || !strings.Contains(sw.buf.String(), "ok-tok-good") {
		t.Fatalf("expected seamless failover to GoodAcct, status=%d body=%s", sw.statusCode, sw.buf.String())
	}
	wantAttempted := []string{"tok-rate", "tok-quota", "tok-5xx", "tok-dead", "tok-good"}
	if strings.Join(seen, ",") != strings.Join(wantAttempted, ",") {
		t.Fatalf("attempted = %v, want %v", seen, wantAttempted)
	}

	// 校验 AuthStatus 精准回报冷却提示与 DeadAcct 的 NeedsReauth 标记
	authSt, err := driver.AuthStatus(context.Background(), inst)
	if err != nil || !authSt.Authenticated {
		t.Fatalf("AuthStatus = %#v err=%v", authSt, err)
	}
	byID := map[string]protocol.AuthAccount{}
	for _, a := range authSt.Accounts {
		byID[a.ID] = a
	}
	if !strings.Contains(byID[ids[0]].Message, "冷却中") || !strings.Contains(byID[ids[1]].Message, "冷却中") || !strings.Contains(byID[ids[2]].Message, "冷却中") {
		t.Fatalf("expected cooldown hints on rate/quota/5xx accounts: %#v", authSt.Accounts)
	}
	if !byID[ids[3]].NeedsReauth {
		t.Fatalf("expected DeadAcct marked NeedsReauth after 12153 revocation, got %#v", byID[ids[3]])
	}

	// 下一次请求：前 4 个号都在冷却/失效中，应直接跳过并一次命中 GoodAcct！
	seen = nil
	resp2, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
	})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("second request failed: status=%d err=%v", resp2.StatusCode, err)
	}
	if strings.Join(seen, ",") != "tok-good" {
		t.Fatalf("expected cooled/revoked accounts skipped, seen=%v", seen)
	}

	// 推进时钟 46 秒（超过 RateAcct 的 Retry-After=45s）且上游恢复：RateAcct 自动解冻恢复可用！
	clock = clock.Add(46 * time.Second)
	mu.Lock()
	delete(statusByTok, "tok-rate")
	mu.Unlock()
	seen = nil
	resp3, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
	})
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("post-cooldown request failed: status=%d err=%v", resp3.StatusCode, err)
	}
	if strings.Join(seen, ",") != "tok-rate" {
		t.Fatalf("expected RateAcct recovered after Retry-After elapsed, seen=%v", seen)
	}
}

func TestNonAccountErrorsNeverFailoverAndListModelsSkipsRevoked(t *testing.T) {
	var chatCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/config":
			if r.Header.Get("Authorization") == "Bearer tok-bad-models" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"agents":[{"name":"cli","models":["deepseek-v4.1-flash","paid-model"]}],"models":[{"id":"deepseek-v4.1-flash","name":"DeepSeek","credits":0},{"id":"paid-model","name":"Paid","credits":"x1.00"}]}}`))
		case "/v2/chat/completions":
			chatCalls.Add(1)
			// 返回普通参数错误 400（非额度/限流），绝不能浪费其他账号去重试
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid temperature parameter"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dir := t.TempDir()
	seedMultiAccounts(t, dir,
		Account{Source: "browser", Edition: "china", Access: "tok-revoked", UID: "u0", RevokedReason: "revoked"},
		Account{Source: "key", Edition: "china", Access: "ck_" + "tok_1", UID: "u1"},
		Account{Source: "key", Edition: "china", Access: "ck_" + "tok_2", UID: "u2"},
	)

	// 1. ListModels 自动跳过已失效的 u0，走 u1 拉取成功
	inst := protocol.InstanceContext{InstanceID: "p-no-fo", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "freeOnly": true}}
	models, err := driver.ListModels(context.Background(), inst)
	if err != nil || len(models) != 1 || models[0].ID != "deepseek-v4.1-flash" {
		t.Fatalf("ListModels should skip revoked u0 and return free model, got %#v err=%v", models, err)
	}

	// 2. freeOnly 拦截付费模型：404 立刻返回，绝不打上游也不换号
	respPaid, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "paid-model", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("paid-model"),
	})
	if err != nil || respPaid.StatusCode != http.StatusNotFound || chatCalls.Load() != 0 {
		t.Fatalf("freeOnly paid rejection should fail fast without hitting upstream: status=%d calls=%d err=%v", respPaid.StatusCode, chatCalls.Load(), err)
	}

	// 3. 上游返回普通 400 参数错误：只尝试 1 次，绝不跨号重试
	resp400, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
		Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
	})
	if err != nil || resp400.StatusCode != http.StatusBadRequest || chatCalls.Load() != 1 {
		t.Fatalf("plain 400 must not failover to second account: status=%d calls=%d err=%v", resp400.StatusCode, chatCalls.Load(), err)
	}
}

func TestConcurrentMultiAccountRoutingRaceSafety(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/config":
			_, _ = w.Write([]byte(`{"code":0,"data":{"agents":[{"name":"cli","models":["deepseek-v4.1-flash"]}],"models":[{"id":"deepseek-v4.1-flash","name":"DeepSeek","credits":0}]}}`))
		case "/v2/chat/completions":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if tok == "tok-flaky" {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"message":"rate limit"}}`))
				return
			}
			writeOKStreamReply(w, "deepseek-v4.1-flash", "ok-"+tok)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	driver := NewDriver(Options{ChinaEndpoint: srv.URL, HTTPClient: srv.Client()})
	dir := t.TempDir()
	seedMultiAccounts(t, dir,
		Account{Source: "key", Edition: "china", Access: "tok-flaky", UID: "u1"},
		Account{Source: "key", Edition: "china", Access: "tok-ok-1", UID: "u2"},
		Account{Source: "key", Edition: "china", Access: "tok-ok-2", UID: "u3"},
	)
	inst := protocol.InstanceContext{InstanceID: "p-race", InstanceDataDir: dir, InstanceConfig: map[string]any{"edition": "china", "accountRoutingMode": "sequential"}}

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := driver.ExecuteHTTP(context.Background(), protocol.HTTPRequest{
				Instance: inst, ModelID: "deepseek-v4.1-flash", Protocol: "openai", Path: "/chat/completions", Body: makeTestChatBody("deepseek-v4.1-flash"),
			})
			if err != nil {
				errs <- err
				return
			}
			if resp.StatusCode != http.StatusOK {
				errs <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent multi-account routing failed: %v", err)
	}
}
