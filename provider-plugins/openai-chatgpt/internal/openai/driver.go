package openai

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const maxErrorResponseBytes = 2 * 1024 * 1024

// Options 配置 OpenAI 官方 ChatGPT 订阅插件驱动（空字段均回退至 OpenAI 官方默认端点）。
type Options struct {
	IssuerURL         string
	APIBaseURL        string
	AppName           string
	HTTPClient        *http.Client
	Protector         SecretProtector
	Now               func() time.Time
	ControlAPITimeout time.Duration
	JWKSTimeout       time.Duration
	RevokeTimeout     time.Duration
	AuthSessionTTL    time.Duration
}

// Driver 实现 eucli-box 供应商插件协议：通过 OpenAI 官方 Sign in with ChatGPT
// 保存多个已登录账号、支持手动切换当前生效账号（不做自动轮询），并对宿主构造的原生
// OpenAI Responses（openai_responses）请求做零翻译直通转发。
type Driver struct {
	issuerURL         string
	apiBaseURL        string
	appName           string
	client            *http.Client
	protector         SecretProtector
	now               func() time.Time
	controlAPITimeout time.Duration
	jwksTimeout       time.Duration
	revokeTimeout     time.Duration
	authSessionTTL    time.Duration

	oidcMu    sync.Mutex
	discovery *oidcDiscovery
	jwksKeys  map[string]*rsa.PublicKey

	authMu      sync.Mutex
	pendingAuth map[string]*pendingOAuthSession

	lockMu        sync.Mutex
	instanceLocks map[string]*sync.Mutex
}

func NewDriver(opts Options) *Driver {
	issuerURL := strings.TrimRight(strings.TrimSpace(opts.IssuerURL), "/")
	if issuerURL == "" {
		issuerURL = defaultIssuerURL
	}
	apiBaseURL := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if apiBaseURL == "" {
		apiBaseURL = defaultAPIBaseURL
	}
	appName := strings.TrimSpace(opts.AppName)
	if appName == "" {
		appName = defaultAppName
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	protector := opts.Protector
	if protector == nil {
		protector = defaultProtector()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	controlAPITimeout := opts.ControlAPITimeout
	if controlAPITimeout <= 0 {
		controlAPITimeout = defaultControlAPITimeout
	}
	jwksTimeout := opts.JWKSTimeout
	if jwksTimeout <= 0 {
		jwksTimeout = defaultJWKSTimeout
	}
	revokeTimeout := opts.RevokeTimeout
	if revokeTimeout <= 0 {
		revokeTimeout = defaultRevokeTimeout
	}
	authSessionTTL := opts.AuthSessionTTL
	if authSessionTTL <= 0 {
		authSessionTTL = defaultAuthSessionTTL
	}
	return &Driver{
		issuerURL:         issuerURL,
		apiBaseURL:        apiBaseURL,
		appName:           appName,
		client:            client,
		protector:         protector,
		now:               nowFn,
		controlAPITimeout: controlAPITimeout,
		jwksTimeout:       jwksTimeout,
		revokeTimeout:     revokeTimeout,
		authSessionTTL:    authSessionTTL,
		pendingAuth:       map[string]*pendingOAuthSession{},
		instanceLocks:     map[string]*sync.Mutex{},
	}
}

func (d *Driver) Configure(_ string, _ map[string]any) {}

func (d *Driver) Close() {
	d.authMu.Lock()
	sessions := make([]*pendingOAuthSession, 0, len(d.pendingAuth))
	for id, s := range d.pendingAuth {
		sessions = append(sessions, s)
		delete(d.pendingAuth, id)
	}
	d.authMu.Unlock()
	for _, s := range sessions {
		s.closeServer()
	}
}

func (d *Driver) instanceLock(instanceDataDir string) *sync.Mutex {
	key := strings.TrimSpace(instanceDataDir)
	d.lockMu.Lock()
	defer d.lockMu.Unlock()
	if mu, ok := d.instanceLocks[key]; ok {
		return mu
	}
	mu := &sync.Mutex{}
	d.instanceLocks[key] = mu
	return mu
}

// ---- Auth ----

func (d *Driver) AuthStart(ctx context.Context, inst protocol.InstanceContext, methodID string, _ map[string]any) (protocol.AuthResult, error) {
	switch strings.TrimSpace(methodID) {
	case "", authMethodChatGPTOAuth:
		return d.startOAuthSession(ctx, inst), nil
	default:
		return protocol.AuthResult{}, fmt.Errorf("unsupported auth method %q", methodID)
	}
}

func (d *Driver) AuthPoll(_ context.Context, _ protocol.InstanceContext, authSessionID string) (protocol.AuthResult, error) {
	sid := strings.TrimSpace(authSessionID)
	d.authMu.Lock()
	sess := d.pendingAuth[sid]
	d.authMu.Unlock()
	if sess == nil {
		return protocol.AuthResult{
			Status:        "expired",
			AuthSessionID: sid,
			MethodID:      authMethodChatGPTOAuth,
			Message:       "登录会话不存在或已过期，请重新发起登录",
		}, nil
	}

	sess.mu.Lock()
	status := sess.status
	res := sess.result
	errMsg := sess.errMsg
	deadline := sess.deadline
	verifyURL := sess.verificationURL
	sess.mu.Unlock()

	switch status {
	case "completed":
		d.removePendingSession(sid)
		if res != nil {
			return *res, nil
		}
		return protocol.AuthResult{Status: "completed", AuthSessionID: sid, MethodID: authMethodChatGPTOAuth}, nil
	case "failed":
		d.removePendingSession(sid)
		return protocol.AuthResult{
			Status:        "failed",
			AuthSessionID: sid,
			MethodID:      authMethodChatGPTOAuth,
			Message:       firstNonEmpty(errMsg, "ChatGPT 登录失败"),
		}, nil
	default:
		if d.now().After(deadline) {
			d.removePendingSession(sid)
			sess.closeServer()
			return protocol.AuthResult{
				Status:        "expired",
				AuthSessionID: sid,
				MethodID:      authMethodChatGPTOAuth,
				Message:       "登录等待超时（超过 5 分钟），请重新发起登录",
			}, nil
		}
		return protocol.AuthResult{
			Status:          "pending",
			AuthSessionID:   sid,
			MethodID:        authMethodChatGPTOAuth,
			VerificationURL: verifyURL,
		}, nil
	}
}

func (d *Driver) removePendingSession(sid string) {
	d.authMu.Lock()
	delete(d.pendingAuth, sid)
	d.authMu.Unlock()
}

func (d *Driver) AuthStatus(_ context.Context, inst protocol.InstanceContext) (protocol.AuthResult, error) {
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	st, err := d.readState(inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{}, err
	}
	return st.buildAuthResult("", "", "", d.now()), nil
}

func (d *Driver) AuthSelect(_ context.Context, inst protocol.InstanceContext, accountID string) (protocol.AuthResult, error) {
	targetID := strings.TrimSpace(accountID)
	if targetID == "" {
		return protocol.AuthResult{}, fmt.Errorf("accountId is required")
	}
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	st, err := d.readState(inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{}, err
	}
	acct, idx := st.findAccount(targetID)
	if idx < 0 || acct == nil {
		return protocol.AuthResult{}, fmt.Errorf("未找到要切换的账号 (%s)", targetID)
	}
	st.ActiveAccountID = acct.ID
	if err := d.writeState(inst.InstanceDataDir, st); err != nil {
		return protocol.AuthResult{}, fmt.Errorf("保存当前生效账号失败: %w", err)
	}
	msg := fmt.Sprintf("已切换生效账号为：%s", acct.displayLabel())
	return st.buildAuthResult("completed", "", msg, d.now()), nil
}

func (d *Driver) AuthLogout(ctx context.Context, inst protocol.InstanceContext, accountID string) (protocol.AuthResult, error) {
	targetID := strings.TrimSpace(accountID)
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()

	st, err := d.readState(inst.InstanceDataDir)
	if err != nil {
		mu.Unlock()
		return protocol.AuthResult{}, err
	}

	var toRevoke []StoredAccount
	msg := ""
	if targetID != "" {
		removed, ok := st.removeAccount(targetID)
		if !ok {
			mu.Unlock()
			return protocol.AuthResult{}, fmt.Errorf("未找到要退出的账号 (%s)", targetID)
		}
		toRevoke = append(toRevoke, removed)
		if st.ActiveAccountID == "" && len(st.Accounts) > 0 {
			msg = fmt.Sprintf("已退出当前生效账号 %s；剩余账号未自动切换，请手动选择生效账号", removed.displayLabel())
		} else {
			msg = fmt.Sprintf("已退出账号：%s", removed.displayLabel())
		}
	} else {
		toRevoke = append(toRevoke, st.Accounts...)
		st.Accounts = nil
		st.ActiveAccountID = ""
		msg = "已退出全部已保存的 ChatGPT 账号"
	}

	if err := d.writeState(inst.InstanceDataDir, st); err != nil {
		mu.Unlock()
		return protocol.AuthResult{}, fmt.Errorf("更新账号存储失败: %w", err)
	}
	result := st.buildAuthResult("completed", "", msg, d.now())
	mu.Unlock()

	for _, acct := range toRevoke {
		d.revokeRefreshToken(ctx, acct)
	}
	return result, nil
}

// ---- Models ----

func (d *Driver) ListModels(ctx context.Context, inst protocol.InstanceContext) ([]protocol.ModelEntry, error) {
	return d.listModelsWithActiveAccount(ctx, inst)
}

// ---- Inference ----

func (d *Driver) ExecuteHTTP(ctx context.Context, req protocol.HTTPRequest) (protocol.HTTPResponse, error) {
	resp, acctLabel, err := d.doResponsesRequest(ctx, req)
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorResponseBytes))
		return buildOpenAIErrorHTTPResponse(resp.StatusCode, rawErr, acctLabel), nil
	}
	body, err := extractCompletedResponseJSON(resp.Body, acctLabel)
	if err != nil {
		return buildOpenAIErrorHTTPResponse(http.StatusBadGateway, mustMarshalErrorPayload("stream_error", err.Error()), acctLabel), nil
	}
	return protocol.HTTPResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string][]string{"Content-Type": {"application/json; charset=utf-8"}},
		Body:       body,
	}, nil
}

func (d *Driver) ExecuteHTTPStream(ctx context.Context, req protocol.HTTPRequest, w protocol.StreamWriter) error {
	resp, acctLabel, err := d.doResponsesRequest(ctx, req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorResponseBytes))
		errResp := buildOpenAIErrorHTTPResponse(resp.StatusCode, rawErr, acctLabel)
		if err := w.SendHead(errResp.StatusCode, errResp.Headers); err != nil {
			return err
		}
		return w.SendChunk(errResp.Body)
	}
	if err := w.SendHead(http.StatusOK, map[string][]string{
		"Content-Type":  {"text/event-stream; charset=utf-8"},
		"Cache-Control": {"no-cache"},
	}); err != nil {
		return err
	}
	return relayRawStream(resp.Body, w)
}

// doResponsesRequest 只使用当前手动选中的生效账号；401 时仅对当前账号刷新一次令牌并重试一次，
// 遇到 429 额度耗尽或权限异常直接返回，绝不静默切换到其他已保存账号。
func (d *Driver) doResponsesRequest(ctx context.Context, req protocol.HTTPRequest) (*http.Response, string, error) {
	sanitized, cacheKey, err := sanitizeSIWCResponsesRequest(req.Body, req.ModelID)
	if err != nil {
		return nil, "", err
	}
	sessionID, threadID := resolveSIWCSessionHeaders(req.Headers, cacheKey)
	acct, err := d.ensureActiveAccount(ctx, req.Instance.InstanceDataDir, false)
	if err != nil {
		return nil, "", err
	}
	resp, err := d.sendResponsesHTTP(ctx, sanitized, acct.AccessToken, sessionID, threadID)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		refreshed, rErr := d.ensureActiveAccount(ctx, req.Instance.InstanceDataDir, true)
		if rErr != nil {
			return nil, "", rErr
		}
		resp, err = d.sendResponsesHTTP(ctx, sanitized, refreshed.AccessToken, sessionID, threadID)
		if err != nil {
			return nil, "", err
		}
		acct = refreshed
	}
	return resp, acct.displayLabel(), nil
}

func (d *Driver) sendResponsesHTTP(ctx context.Context, body []byte, accessToken string, sessionID string, threadID string) (*http.Response, error) {
	endpoint := strings.TrimRight(d.apiBaseURL, "/") + "/responses"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+accessToken)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	if sessionID != "" {
		httpReq.Header.Set("Session-Id", sessionID)
	}
	if threadID != "" {
		httpReq.Header.Set("Thread-Id", threadID)
	}
	return d.client.Do(httpReq)
}

func buildOpenAIErrorHTTPResponse(status int, raw []byte, accountLabel string) protocol.HTTPResponse {
	code, _ := extractOpenAIErrorCodeAndMessage(raw)
	friendly := formatOpenAIHTTPError(status, raw, accountLabel)
	return protocol.HTTPResponse{
		StatusCode: status,
		Headers:    map[string][]string{"Content-Type": {"application/json; charset=utf-8"}},
		Body:       mustMarshalErrorPayload(code, friendly),
	}
}

func mustMarshalErrorPayload(code string, message string) []byte {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    firstNonEmpty(code, "api_error"),
			"code":    code,
		},
	})
	return b
}
