package openai

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	defaultIssuerURL          = "https://auth.openai.com"
	defaultAPIBaseURL         = "https://api.openai.com/v1"
	defaultAppName            = "eucli-box"
	dynamicAgentClientID      = "dynamic_agent_client"
	oauthScopes               = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	oauthCallbackPath         = "/auth/callback"
	authMethodChatGPTOAuth    = "chatgpt_oauth"
	defaultControlAPITimeout  = 25 * time.Second
	defaultJWKSTimeout        = 15 * time.Second
	defaultRevokeTimeout      = 10 * time.Second
	defaultAuthSessionTTL     = 5 * time.Minute
	earlyRefreshWindow        = 60 * time.Second
	callbackReadHeaderTimeout = 10 * time.Second
	callbackShutdownTimeout   = 2 * time.Second
	maxTokenResponseBytes     = 2 * 1024 * 1024
)

var validClientIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,200}$`)

type pendingOAuthSession struct {
	id              string
	instanceID      string
	instanceDataDir string
	state           string
	nonce           string
	verifier        string
	redirectURI     string
	verificationURL string
	deadline        time.Time
	server          *http.Server

	mu     sync.Mutex
	status string // pending | completed | failed | expired
	result *protocol.AuthResult
	errMsg string
	closed bool
}

func (s *pendingOAuthSession) closeServer() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	srv := s.server
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), callbackShutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func (s *pendingOAuthSession) finishFailed(message string) {
	s.mu.Lock()
	if s.status == "pending" {
		s.status = "failed"
		s.errMsg = strings.TrimSpace(message)
	}
	s.mu.Unlock()
	go s.closeServer()
}

func (s *pendingOAuthSession) finishCompleted(res protocol.AuthResult) {
	s.mu.Lock()
	if s.status == "pending" {
		s.status = "completed"
		cp := res
		s.result = &cp
	}
	s.mu.Unlock()
	go s.closeServer()
}

func (d *Driver) startOAuthSession(ctx context.Context, inst protocol.InstanceContext) protocol.AuthResult {
	disc, err := d.discoverOIDC(ctx)
	if err != nil {
		return protocol.AuthResult{Status: "failed", MethodID: authMethodChatGPTOAuth, Message: err.Error()}
	}

	// 检查该实例是否已有已登录账号：追加新账号时附加 prompt=login，方便用户在浏览器中选择另一个账号。
	hasExisting := false
	if existingState, rErr := d.readState(inst.InstanceDataDir); rErr == nil && len(existingState.Accounts) > 0 {
		hasExisting = true
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return protocol.AuthResult{Status: "failed", MethodID: authMethodChatGPTOAuth, Message: "无法启动本地回环回调端口: " + err.Error()}
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		return protocol.AuthResult{Status: "failed", MethodID: authMethodChatGPTOAuth, Message: "本地回调端口解析失败"}
	}

	state := randomBase64URL(32)
	nonce := randomBase64URL(32)
	verifier := randomBase64URL(32)
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", tcpAddr.Port, oauthCallbackPath)

	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		_ = ln.Close()
		return protocol.AuthResult{Status: "failed", MethodID: authMethodChatGPTOAuth, Message: "授权地址格式无效"}
	}
	q := authURL.Query()
	q.Set("client_id", dynamicAgentClientID)
	q.Set("agent_name_hint", d.appName)
	q.Set("response_type", "code")
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", oauthScopes)
	q.Set("resource", d.apiBaseURL)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", challenge)
	if hasExisting {
		q.Set("prompt", "login")
	}
	authURL.RawQuery = q.Encode()

	sid := "oai_sess_" + randomHex(8)
	sess := &pendingOAuthSession{
		id:              sid,
		instanceID:      inst.InstanceID,
		instanceDataDir: inst.InstanceDataDir,
		state:           state,
		nonce:           nonce,
		verifier:        verifier,
		redirectURI:     redirectURI,
		verificationURL: authURL.String(),
		deadline:        d.now().Add(d.authSessionTTL),
		status:          "pending",
	}

	mux := http.NewServeMux()
	mux.HandleFunc(oauthCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		d.handleOAuthCallback(sess, tcpAddr.Port, w, r)
	})
	sess.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: callbackReadHeaderTimeout,
	}

	d.authMu.Lock()
	d.pendingAuth[sid] = sess
	d.authMu.Unlock()

	go func() {
		if serveErr := sess.server.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			sess.finishFailed("本地回调服务异常中止: " + serveErr.Error())
		}
	}()

	instructions := "请在浏览器中登录 ChatGPT 官方账号并同意授权，完成后将自动保存。"
	if hasExisting {
		instructions = "请在浏览器中登录要添加的另一个 ChatGPT 账号并同意授权，完成后将在账号列表中展示并由你手动切换生效。"
	}
	return protocol.AuthResult{
		Status:          "pending",
		AuthSessionID:   sid,
		MethodID:        authMethodChatGPTOAuth,
		VerificationURL: sess.verificationURL,
		Instructions:    instructions,
	}
}

func (d *Driver) handleOAuthCallback(sess *pendingOAuthSession, port int, w http.ResponseWriter, r *http.Request) {
	const completeScript = `history.replaceState(null, "", "/auth/complete");`
	scriptHashBytes := sha256.Sum256([]byte(completeScript))
	scriptHash := base64.StdEncoding.EncodeToString(scriptHashBytes[:])
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'sha256-%s'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'", scriptHash))

	expectedHost := fmt.Sprintf("127.0.0.1:%d", port)
	if r.Method != http.MethodGet || r.Host != expectedHost {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	stateVals := q["state"]
	if len(stateVals) != 1 || subtle.ConstantTimeCompare([]byte(stateVals[0]), []byte(sess.state)) != 1 {
		http.Error(w, "Invalid sign-in state.", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>返回 eucli-studio</title><style>body{font:16px system-ui;max-width:30rem;margin:16vh auto;padding:24px;color:#202123}h1{font-size:24px}</style><h1>已完成浏览器授权</h1><p>正在同步你的 ChatGPT 账号登录状态，可以关闭此页面并返回应用。</p><script>%s</script></html>`, completeScript)

	if errCode := strings.TrimSpace(q.Get("error")); errCode != "" {
		sess.finishFailed(friendlyOAuthError(errCode, q.Get("error_description")))
		return
	}
	codeVals := q["code"]
	clientVals := q["client_id"]
	if len(codeVals) != 1 || strings.TrimSpace(codeVals[0]) == "" {
		sess.finishFailed("ChatGPT 未返回授权码，请重新登录")
		return
	}
	issuedClientID := ""
	if len(clientVals) == 1 {
		issuedClientID = strings.TrimSpace(clientVals[0])
	}
	if len(clientVals) != 1 || !validClientIDRe.MatchString(issuedClientID) || issuedClientID == dynamicAgentClientID {
		sess.finishFailed("ChatGPT 动态客户端注册未完成，请重新尝试登录")
		return
	}

	go d.completeOAuthExchange(sess, strings.TrimSpace(codeVals[0]), issuedClientID)
}

func (d *Driver) completeOAuthExchange(sess *pendingOAuthSession, code string, issuedClientID string) {
	ctx, cancel := context.WithTimeout(context.Background(), d.controlAPITimeout)
	defer cancel()

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {issuedClientID},
		"code":          {code},
		"code_verifier": {sess.verifier},
		"redirect_uri":  {sess.redirectURI},
		"resource":      {d.apiBaseURL},
	}
	tok, err := d.exchangeToken(ctx, form, nil)
	if err != nil {
		sess.finishFailed(err.Error())
		return
	}
	if strings.TrimSpace(tok.IDToken) == "" {
		sess.finishFailed("ChatGPT 未返回可校验的 id_token，请重新登录")
		return
	}
	now := d.now()
	ident, err := d.verifyIDToken(ctx, tok.IDToken, issuedClientID, sess.nonce, now)
	if err != nil {
		sess.finishFailed("账号身份校验失败: " + err.Error())
		return
	}
	label := firstNonEmpty(ident.Name, ident.Email, ident.Subject)
	acct := StoredAccount{
		Subject:         ident.Subject,
		ClientID:        issuedClientID,
		Email:           ident.Email,
		Name:            ident.Name,
		Label:           label,
		MethodID:        authMethodChatGPTOAuth,
		Scopes:          tok.Scopes,
		AccessToken:     tok.AccessToken,
		RefreshToken:    tok.RefreshToken,
		ExpiresAt:       tok.ExpiresAt,
		EarliestRefresh: tok.EarliestRefresh,
		SavedAt:         now.UTC().Format(time.RFC3339),
	}

	mu := d.instanceLock(sess.instanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	st, err := d.readState(sess.instanceDataDir)
	if err != nil {
		sess.finishFailed(err.Error())
		return
	}
	saved, becameActive := st.upsertAccount(acct)
	if err := d.writeState(sess.instanceDataDir, st); err != nil {
		sess.finishFailed("保存加密凭据失败: " + err.Error())
		return
	}

	doneMsg := fmt.Sprintf("已登录并生效：%s", saved.displayLabel())
	if !becameActive {
		doneMsg = fmt.Sprintf("已添加账号 %s，可在列表中手动切换生效", saved.displayLabel())
	}
	res := st.buildAuthResult("completed", sess.id, doneMsg, now)
	sess.finishCompleted(res)
}

type parsedTokenResponse struct {
	AccessToken     string
	RefreshToken    string
	IDToken         string
	Scopes          []string
	ExpiresAt       int64
	EarliestRefresh int64
}

func (d *Driver) exchangeToken(ctx context.Context, form url.Values, fallbackScopes []string) (parsedTokenResponse, error) {
	disc, err := d.discoverOIDC(ctx)
	if err != nil {
		return parsedTokenResponse{}, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, d.controlAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return parsedTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return parsedTokenResponse{}, fmt.Errorf("令牌请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return parsedTokenResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code, desc := extractOAuthErrorFields(raw)
		return parsedTokenResponse{}, &oauthTokenError{
			StatusCode: resp.StatusCode,
			Code:       code,
			Message:    friendlyOAuthError(code, desc),
		}
	}
	return parseTokenJSON(raw, fallbackScopes, d.now())
}

type oauthTokenError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *oauthTokenError) Error() string { return e.Message }

func isTerminalRefreshError(err error) bool {
	var tokErr *oauthTokenError
	if !errors.As(err, &tokErr) {
		return false
	}
	switch tokErr.Code {
	case "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused":
		return true
	default:
		return false
	}
}

func parseTokenJSON(raw []byte, fallbackScopes []string, now time.Time) (parsedTokenResponse, error) {
	var body struct {
		AccessToken       string `json:"access_token"`
		RefreshToken      string `json:"refresh_token"`
		IDToken           string `json:"id_token"`
		TokenType         string `json:"token_type"`
		ExpiresIn         int64  `json:"expires_in"`
		Scope             string `json:"scope"`
		EarliestRefreshAt any    `json:"earliest_refresh_at"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return parsedTokenResponse{}, fmt.Errorf("解析令牌响应失败: %w", err)
	}
	if strings.TrimSpace(body.AccessToken) == "" || !strings.EqualFold(strings.TrimSpace(body.TokenType), "bearer") || body.ExpiresIn <= 0 {
		return parsedTokenResponse{}, fmt.Errorf("OpenAI 返回的令牌不完整，请重新登录")
	}
	scopes := strings.Fields(body.Scope)
	if len(scopes) == 0 {
		scopes = append([]string(nil), fallbackScopes...)
	}
	return parsedTokenResponse{
		AccessToken:     strings.TrimSpace(body.AccessToken),
		RefreshToken:    strings.TrimSpace(body.RefreshToken),
		IDToken:         strings.TrimSpace(body.IDToken),
		Scopes:          scopes,
		ExpiresAt:       now.UnixMilli() + body.ExpiresIn*1000,
		EarliestRefresh: parseEarliestRefresh(body.EarliestRefreshAt),
	}, nil
}

func parseEarliestRefresh(v any) int64 {
	switch x := v.(type) {
	case float64:
		n := int64(x)
		if n > 0 && n < 1e12 {
			return n * 1000
		}
		return n
	case string:
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(x)); err == nil {
			return ts.UnixMilli()
		}
	}
	return 0
}

func extractOAuthErrorFields(raw []byte) (string, string) {
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return "", strings.TrimSpace(string(raw))
	}
	if errObj, ok := payload["error"].(map[string]any); ok {
		return firstNonEmpty(strOf(errObj["code"]), strOf(errObj["type"])), strOf(errObj["message"])
	}
	return strOf(payload["error"]), firstNonEmpty(strOf(payload["error_description"]), strOf(payload["message"]))
}

func friendlyOAuthError(code string, desc string) string {
	switch strings.TrimSpace(code) {
	case "access_denied":
		return "已取消 ChatGPT 登录授权"
	case "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused":
		return "当前 ChatGPT 登录已过期或失效，请重新登录"
	case "invalid_client":
		return "ChatGPT 客户端注册无效，请重新登录"
	default:
		if msg := strings.TrimSpace(desc); msg != "" {
			return "ChatGPT 认证失败: " + msg
		}
		if strings.TrimSpace(code) != "" {
			return "ChatGPT 认证失败 (" + strings.TrimSpace(code) + ")"
		}
		return "ChatGPT 认证失败"
	}
}

// ensureActiveAccount 只读取并按需续期当前手动选中的生效账号，绝不自动轮询切换到其他账号。
func (d *Driver) ensureActiveAccount(ctx context.Context, instanceDataDir string, forceRefresh bool) (StoredAccount, error) {
	mu := d.instanceLock(instanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	st, err := d.readState(instanceDataDir)
	if err != nil {
		return StoredAccount{}, err
	}
	acct, idx := st.activeAccount()
	if acct == nil {
		if len(st.Accounts) > 0 {
			return StoredAccount{}, fmt.Errorf("当前未选择生效的 ChatGPT 账号，请在供应商详情的账号列表中手动点击「设为生效」")
		}
		return StoredAccount{}, fmt.Errorf("尚未登录 ChatGPT 官方账号，请先在供应商详情中完成登录认证")
	}
	if acct.NeedsReauth {
		return StoredAccount{}, fmt.Errorf("当前生效账号（%s）登录已失效，请重新登录或手动切换其他账号", acct.displayLabel())
	}

	now := d.now()
	if !forceRefresh && !acct.isStale(now) {
		return *acct, nil
	}
	if !acct.refreshable() {
		acct.NeedsReauth = true
		acct.ErrorMessage = "刷新令牌不可用，请重新登录"
		_ = d.writeState(instanceDataDir, st)
		return StoredAccount{}, fmt.Errorf("当前生效账号（%s）需要重新登录", acct.displayLabel())
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {acct.ClientID},
		"refresh_token": {acct.RefreshToken},
		"resource":      {d.apiBaseURL},
	}
	tok, err := d.exchangeToken(ctx, form, acct.Scopes)
	if err != nil {
		if isTerminalRefreshError(err) {
			acct.NeedsReauth = true
			acct.ErrorMessage = err.Error()
			_ = d.writeState(instanceDataDir, st)
		}
		return StoredAccount{}, fmt.Errorf("刷新账号 %s 令牌失败: %w", acct.displayLabel(), err)
	}
	if tok.IDToken != "" {
		ident, vErr := d.verifyIDToken(ctx, tok.IDToken, acct.ClientID, "", now)
		if vErr != nil {
			return StoredAccount{}, fmt.Errorf("刷新后校验账号身份失败: %w", vErr)
		}
		if acct.Subject != "" && ident.Subject != acct.Subject {
			acct.NeedsReauth = true
			acct.ErrorMessage = "刷新返回的账号身份不匹配，请重新登录原账号"
			_ = d.writeState(instanceDataDir, st)
			return StoredAccount{}, fmt.Errorf("%s", acct.ErrorMessage)
		}
		if ident.Name != "" {
			acct.Name = ident.Name
		}
		if ident.Email != "" {
			acct.Email = ident.Email
		}
		acct.Label = firstNonEmpty(acct.Name, acct.Email, acct.Label)
	}
	acct.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		acct.RefreshToken = tok.RefreshToken
	}
	acct.Scopes = tok.Scopes
	acct.ExpiresAt = tok.ExpiresAt
	acct.EarliestRefresh = tok.EarliestRefresh
	acct.NeedsReauth = false
	acct.ErrorMessage = ""
	acct.SavedAt = now.UTC().Format(time.RFC3339)
	st.Accounts[idx] = *acct
	if err := d.writeState(instanceDataDir, st); err != nil {
		return StoredAccount{}, fmt.Errorf("保存刷新后的账号凭据失败: %w", err)
	}
	return *acct, nil
}

func (d *Driver) revokeRefreshToken(ctx context.Context, acct StoredAccount) {
	if strings.TrimSpace(acct.RefreshToken) == "" || strings.TrimSpace(acct.ClientID) == "" {
		return
	}
	disc, err := d.discoverOIDC(ctx)
	if err != nil || strings.TrimSpace(disc.RevocationEndpoint) == "" {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, d.revokeTimeout)
	defer cancel()
	form := url.Values{
		"token":           {acct.RefreshToken},
		"token_type_hint": {"refresh_token"},
		"client_id":       {acct.ClientID},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, disc.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := d.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
}
