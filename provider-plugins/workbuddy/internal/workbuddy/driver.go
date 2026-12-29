package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

const maxUpstreamErrorBytes = 4 * 1024 * 1024

type Options struct {
	ChinaEndpoint           string
	IntlEndpoint            string
	HTTPClient              *http.Client
	AllowInsecureAuthURL    bool
	ControlAPITimeout       time.Duration
	ModelConfigTimeout      time.Duration
	EnterpriseModelsTimeout time.Duration
	Now                     func() time.Time
	RandIntn                func(int) int
}

type Driver struct {
	china                   Site
	intl                    Site
	client                  *http.Client
	allowInsecureAuthURL    bool
	controlAPITimeout       time.Duration
	modelConfigTimeout      time.Duration
	enterpriseModelsTimeout time.Duration
	now                     func() time.Time
	salt                    string
	extras                  *extraStore
	router                  *accountRouter

	authMu      sync.Mutex
	pendingAuth map[string]*pendingAuthSession
	aheadRetry  map[string]aheadBackoff

	lockMu        sync.Mutex
	instanceLocks map[string]*sync.Mutex

	modelCacheMu sync.Mutex
	modelCache   map[string]cachedModels
}

type cachedModels struct {
	models    []discoveredModel
	fetchedAt time.Time
}

func NewDriver(opts Options) *Driver {
	china := chinaSite
	if e := strings.TrimRight(strings.TrimSpace(opts.ChinaEndpoint), "/"); e != "" {
		china.Endpoint = e
	}
	intl := intlSite
	if e := strings.TrimRight(strings.TrimSpace(opts.IntlEndpoint), "/"); e != "" {
		intl.Endpoint = e
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	controlAPITimeout := opts.ControlAPITimeout
	if controlAPITimeout <= 0 {
		controlAPITimeout = defaultControlAPITimeout
	}
	modelConfigTimeout := opts.ModelConfigTimeout
	if modelConfigTimeout <= 0 {
		modelConfigTimeout = defaultModelConfigTimeout
	}
	enterpriseModelsTimeout := opts.EnterpriseModelsTimeout
	if enterpriseModelsTimeout <= 0 {
		enterpriseModelsTimeout = defaultEnterpriseModelsTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Driver{
		china:                   china,
		intl:                    intl,
		client:                  client,
		allowInsecureAuthURL:    opts.AllowInsecureAuthURL,
		controlAPITimeout:       controlAPITimeout,
		modelConfigTimeout:      modelConfigTimeout,
		enterpriseModelsTimeout: enterpriseModelsTimeout,
		now:                     nowFn,
		salt:                    randomHex16(),
		extras:                  newExtraStore(),
		router:                  newAccountRouter(opts.RandIntn),
		pendingAuth:             map[string]*pendingAuthSession{},
		aheadRetry:              map[string]aheadBackoff{},
		instanceLocks:           map[string]*sync.Mutex{},
		modelCache:              map[string]cachedModels{},
	}
}

func (d *Driver) Configure(_ string, _ map[string]any) {}

func (d *Driver) Close() {
	d.authMu.Lock()
	clear(d.pendingAuth)
	d.authMu.Unlock()
}

func (d *Driver) siteForInstance(inst protocol.InstanceContext) Site {
	edition := strings.ToLower(strings.TrimSpace(strOf(inst.InstanceConfig["edition"])))
	if edition == EditionIntl {
		return d.intl
	}
	return d.china
}

func instanceRouterKey(inst protocol.InstanceContext) string {
	return firstNonEmpty(inst.InstanceDataDir, inst.InstanceID, "default")
}

func instanceBool(cfg map[string]any, key string, fallback bool) bool {
	if cfg == nil {
		return fallback
	}
	if v, ok := cfg[key].(bool); ok {
		return v
	}
	return fallback
}

// ---- Auth ----

func (d *Driver) startBrowserAuthOutcome(ctx context.Context, site Site, inst protocol.InstanceContext) protocol.AuthResult {
	sess, err := d.startBrowserSignIn(ctx, site, inst.InstanceID, inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{Status: "failed", MethodID: "browser", Message: err.Error()}
	}
	return protocol.AuthResult{
		Status:          "pending",
		AuthSessionID:   sess.ID,
		MethodID:        "browser",
		VerificationURL: sess.VerificationURL,
		Instructions:    fmt.Sprintf("请在浏览器中登录 %s（支持个人号与企业/教育版账号，可重复添加多个账号参与轮询），登录完成后将自动同步。", site.Name),
	}
}

func (d *Driver) AuthStart(ctx context.Context, inst protocol.InstanceContext, methodID string, input map[string]any) (protocol.AuthResult, error) {
	site := d.siteForInstance(inst)
	switch strings.TrimSpace(methodID) {
	case "browser", "":
		return d.startBrowserAuthOutcome(ctx, site, inst), nil
	case "api_key":
		key := strings.TrimSpace(strOf(input["apiKey"]))
		if key == "" {
			return protocol.AuthResult{Status: "failed", MethodID: "api_key", Message: "API Key 不能为空"}, nil
		}
		tail := key
		if len(tail) > 8 {
			tail = tail[len(tail)-8:]
		}
		acct := Account{
			Source:       "key",
			Edition:      site.Edition,
			Access:       key,
			UID:          "anonymous_" + tail,
			AccountLabel: fmt.Sprintf("%s Key (…%s)", site.Name, tail),
		}
		mu := d.instanceLock(inst.InstanceDataDir)
		mu.Lock()
		defer mu.Unlock()
		store, err := readAccountStore(inst.InstanceDataDir)
		if err != nil {
			return protocol.AuthResult{}, err
		}
		acctID := store.upsertAccount(acct)
		if err := writeAccountStore(inst.InstanceDataDir, store); err != nil {
			return protocol.AuthResult{}, err
		}
		instKey := instanceRouterKey(inst)
		d.router.clearAccount(instKey, acctID)
		d.clearAheadFailure(inst.InstanceDataDir + "|" + acctID)
		now := d.now()
		return store.buildAuthResult(site, "completed", "", "api_key", "", now, parseRoutingMode(inst.InstanceConfig), d.router.cooldownSnapshot(instKey, now)), nil
	default:
		return protocol.AuthResult{}, fmt.Errorf("unsupported auth method %q", methodID)
	}
}

func (d *Driver) pollPendingToken(ctx context.Context, sess *pendingAuthSession, authSessionID, queryState string) (*Account, *protocol.AuthResult) {
	if sess.TokenAccount != nil {
		return sess.TokenAccount, nil
	}
	data, err := d.callAPI(ctx, sess.Site.Endpoint, sess.Site, http.MethodGet, "/v2/plugin/auth/token?state="+queryState, nil, nil)
	if err != nil {
		var wbe *wbError
		if errors.As(err, &wbe) && (wbe.Code == 11217 || wbe.Status == http.StatusRequestTimeout || wbe.Status == http.StatusTooManyRequests) {
			return nil, &protocol.AuthResult{Status: "pending", AuthSessionID: authSessionID, MethodID: "browser", VerificationURL: sess.VerificationURL}
		}
		d.authMu.Lock()
		delete(d.pendingAuth, authSessionID)
		d.authMu.Unlock()
		return nil, &protocol.AuthResult{Status: "failed", AuthSessionID: authSessionID, MethodID: "browser", Message: err.Error()}
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil, &protocol.AuthResult{Status: "pending", AuthSessionID: authSessionID, MethodID: "browser", VerificationURL: sess.VerificationURL}
	}
	merged, err := mergeTokenPayload(&Account{Source: "browser", Edition: sess.Site.Edition}, data, d.now())
	if err != nil {
		return nil, &protocol.AuthResult{Status: "pending", AuthSessionID: authSessionID, MethodID: "browser", VerificationURL: sess.VerificationURL}
	}
	d.authMu.Lock()
	sess.TokenAccount = merged
	d.authMu.Unlock()
	return merged, nil
}

func (d *Driver) AuthPoll(ctx context.Context, inst protocol.InstanceContext, authSessionID string) (protocol.AuthResult, error) {
	d.authMu.Lock()
	sess := d.pendingAuth[authSessionID]
	d.authMu.Unlock()
	if sess == nil {
		return protocol.AuthResult{Status: "expired", AuthSessionID: authSessionID, Message: "登录会话不存在或已过期，请重新发起登录"}, nil
	}
	if d.now().After(sess.Deadline) {
		d.authMu.Lock()
		delete(d.pendingAuth, authSessionID)
		d.authMu.Unlock()
		return protocol.AuthResult{Status: "expired", AuthSessionID: authSessionID, Message: "登录等待超时（超过 5 分钟），请重新发起登录"}, nil
	}

	q := url.QueryEscape(sess.State)
	acct, early := d.pollPendingToken(ctx, sess, authSessionID, q)
	if early != nil {
		return *early, nil
	}

	whoRaw, err := d.callAPI(ctx, sess.Site.Endpoint, sess.Site, http.MethodGet, "/v2/plugin/login/account?state="+q, map[string]string{
		"Authorization":      "Bearer " + acct.Access,
		"X-Domain":           sess.Site.DomainFor(acct),
		"X-No-User-Id":       "true",
		"X-No-Enterprise-Id": "true",
	}, nil)
	if err != nil {
		var wbe *wbError
		if errors.As(err, &wbe) && (wbe.Code == 12151 || wbe.Status == http.StatusRequestTimeout || wbe.Status == http.StatusTooManyRequests) {
			return protocol.AuthResult{Status: "pending", AuthSessionID: authSessionID, MethodID: "browser", VerificationURL: sess.VerificationURL}, nil
		}
		d.authMu.Lock()
		delete(d.pendingAuth, authSessionID)
		d.authMu.Unlock()
		return protocol.AuthResult{Status: "failed", AuthSessionID: authSessionID, MethodID: "browser", Message: err.Error()}, nil
	}
	var who struct {
		UID            string `json:"uid"`
		Nickname       string `json:"nickname"`
		PhoneNumber    string `json:"phoneNumber"`
		Type           string `json:"type"`
		EnterpriseID   string `json:"enterpriseId"`
		EnterpriseName string `json:"enterpriseName"`
	}
	_ = json.Unmarshal(whoRaw, &who)
	acct.UID = strings.TrimSpace(who.UID)
	entID, entName := d.resolveEnterprise(ctx, sess.Site, acct, acct.UID, who.Type, who.EnterpriseID, who.EnterpriseName)
	acct.EnterpriseID = entID
	acct.EnterpriseName = entName
	acct.AccountLabel = firstNonEmpty(formatAccountLabel(who.Nickname, who.PhoneNumber, acct.UID, entID, entName), sess.Site.Name)

	dataDir := firstNonEmpty(inst.InstanceDataDir, sess.InstanceDataDir)
	mu := d.instanceLock(dataDir)
	mu.Lock()
	store, err := readAccountStore(dataDir)
	if err != nil {
		mu.Unlock()
		return protocol.AuthResult{}, err
	}
	acctID := store.upsertAccount(*acct)
	if err := writeAccountStore(dataDir, store); err != nil {
		mu.Unlock()
		return protocol.AuthResult{}, err
	}
	mu.Unlock()

	d.authMu.Lock()
	delete(d.pendingAuth, authSessionID)
	d.authMu.Unlock()
	instKey := firstNonEmpty(dataDir, inst.InstanceID, sess.InstanceID, "default")
	d.router.clearAccount(instKey, acctID)
	d.clearAheadFailure(dataDir + "|" + acctID)

	now := d.now()
	return store.buildAuthResult(sess.Site, "completed", authSessionID, "browser", "", now, parseRoutingMode(inst.InstanceConfig), d.router.cooldownSnapshot(instKey, now)), nil
}

func (d *Driver) AuthStatus(_ context.Context, inst protocol.InstanceContext) (protocol.AuthResult, error) {
	site := d.siteForInstance(inst)
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	store, err := readAccountStore(inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{Authenticated: false, Message: err.Error()}, nil
	}
	now := d.now()
	instKey := instanceRouterKey(inst)
	return store.buildAuthResult(site, "", "", "", "", now, parseRoutingMode(inst.InstanceConfig), d.router.cooldownSnapshot(instKey, now)), nil
}

func (d *Driver) AuthSelect(_ context.Context, inst protocol.InstanceContext, accountID string) (protocol.AuthResult, error) {
	targetID := strings.TrimSpace(accountID)
	if targetID == "" {
		return protocol.AuthResult{}, fmt.Errorf("accountId is required")
	}
	site := d.siteForInstance(inst)
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	store, err := readAccountStore(inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{}, err
	}
	acct, idx := store.findAccount(targetID)
	if idx < 0 || acct == nil {
		return protocol.AuthResult{}, fmt.Errorf("未找到要切换的账号 (%s)", targetID)
	}
	store.ActiveAccountID = acct.ID
	if err := writeAccountStore(inst.InstanceDataDir, store); err != nil {
		return protocol.AuthResult{}, fmt.Errorf("保存首选账号失败：%w", err)
	}
	instKey := instanceRouterKey(inst)
	d.router.clearAccount(instKey, acct.ID)
	now := d.now()
	msg := fmt.Sprintf("已将 %s 设为首选生效账号", acct.displayLabel(site))
	return store.buildAuthResult(site, "completed", "", acct.methodID(), msg, now, parseRoutingMode(inst.InstanceConfig), d.router.cooldownSnapshot(instKey, now)), nil
}

func (d *Driver) AuthLogout(_ context.Context, inst protocol.InstanceContext, accountID string) (protocol.AuthResult, error) {
	targetID := strings.TrimSpace(accountID)
	site := d.siteForInstance(inst)
	instKey := instanceRouterKey(inst)

	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	defer mu.Unlock()

	if targetID == "" {
		d.authMu.Lock()
		for sid, sess := range d.pendingAuth {
			if sess.InstanceDataDir == inst.InstanceDataDir || sess.InstanceID == inst.InstanceID {
				delete(d.pendingAuth, sid)
			}
		}
		d.authMu.Unlock()
		d.router.clearInstance(instKey)
		if err := deleteAccountStore(inst.InstanceDataDir); err != nil {
			return protocol.AuthResult{}, err
		}
		return protocol.AuthResult{
			Status:        "completed",
			Authenticated: false,
			Message:       "已退出全部已保存的 WorkBuddy 账号",
		}, nil
	}

	store, err := readAccountStore(inst.InstanceDataDir)
	if err != nil {
		return protocol.AuthResult{}, err
	}
	now := d.now()
	removed, ok := store.removeAccount(targetID, now)
	if !ok {
		return protocol.AuthResult{}, fmt.Errorf("未找到要退出的账号 (%s)", targetID)
	}
	d.router.clearAccount(instKey, removed.ID)
	d.clearAheadFailure(inst.InstanceDataDir + "|" + removed.ID)
	if len(store.Accounts) == 0 {
		if err := deleteAccountStore(inst.InstanceDataDir); err != nil {
			return protocol.AuthResult{}, err
		}
	} else if err := writeAccountStore(inst.InstanceDataDir, store); err != nil {
		return protocol.AuthResult{}, err
	}
	msg := fmt.Sprintf("已退出账号：%s", removed.displayLabel(site))
	return store.buildAuthResult(site, "completed", "", "", msg, now, parseRoutingMode(inst.InstanceConfig), d.router.cooldownSnapshot(instKey, now)), nil
}

// ---- Models ----

func (d *Driver) cachedOrLiveModels(ctx context.Context, site Site, acct *Account, inst protocol.InstanceContext, force bool) ([]discoveredModel, error) {
	cacheKey := inst.InstanceDataDir + "|" + site.Edition + "|" + acct.ID
	if !force {
		d.modelCacheMu.Lock()
		c, ok := d.modelCache[cacheKey]
		d.modelCacheMu.Unlock()
		if ok && d.now().Sub(c.fetchedAt) < 60*time.Second && len(c.models) > 0 {
			return c.models, nil
		}
	}
	models, err := d.fetchLiveModels(ctx, site, acct)
	if err != nil {
		return nil, err
	}
	d.modelCacheMu.Lock()
	d.modelCache[cacheKey] = cachedModels{models: models, fetchedAt: d.now()}
	d.modelCacheMu.Unlock()
	return models, nil
}

func (d *Driver) ListModels(ctx context.Context, inst protocol.InstanceContext) ([]protocol.ModelEntry, error) {
	site := d.siteForInstance(inst)
	freeOnly := instanceBool(inst.InstanceConfig, "freeOnly", false)
	candidates, err := d.planAccountsForInstance(site, inst, RoutingModeFailover)
	if err != nil {
		return nil, err
	}
	// 优先用可查询实时模型配置（/v3/config）的账号拉取，避免混合池里普通 API Key 抢先返回无计费信息的内置兜底列表。
	ordered := make([]Account, 0, len(candidates))
	var fallbackKeys []Account
	for _, cand := range candidates {
		c := cand
		if canFetchRemoteConfig(&c) {
			ordered = append(ordered, c)
		} else {
			fallbackKeys = append(fallbackKeys, c)
		}
	}
	ordered = append(ordered, fallbackKeys...)

	var lastAuthErr error
	var lastModelErr error
	hadFreshAccount := false
	for _, cand := range ordered {
		acct, aErr := d.ensureFreshAccountByID(ctx, site, inst.InstanceDataDir, cand.ID, false)
		if aErr != nil {
			lastAuthErr = aErr
			continue
		}
		hadFreshAccount = true
		models, mErr := d.cachedOrLiveModels(ctx, site, acct, inst, true)
		if mErr == nil {
			return toProtocolModels(models, freeOnly), nil
		}
		lastModelErr = mErr
	}
	if !hadFreshAccount {
		return nil, lastAuthErr
	}
	if freeOnly {
		return nil, fmt.Errorf("开启「仅使用免费模型」时无法拉取实时计费清单：%w", lastModelErr)
	}
	return toProtocolModels(builtinModelsForSite(site), freeOnly), nil
}

func (d *Driver) planAccountsForInstance(site Site, inst protocol.InstanceContext, mode RoutingMode) ([]Account, error) {
	mu := d.instanceLock(inst.InstanceDataDir)
	mu.Lock()
	store, err := readAccountStore(inst.InstanceDataDir)
	mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("读取 %s 凭据失败：%w", site.Name, err)
	}
	if len(store.Accounts) == 0 {
		return nil, fmt.Errorf("%s 尚未登录，请在供应商详情中完成账号认证", site.Name)
	}
	candidates := d.router.planCandidates(instanceRouterKey(inst), store, mode, d.now())
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%s 已保存的 %d 个账号均已失效，请在供应商详情中重新登录", site.Name, len(store.Accounts))
	}
	return candidates, nil
}

// ---- Request Execution ----

func jsonErrorHTTPResponse(status int, message, code string) *protocol.HTTPResponse {
	payload, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    "invalid_request_error",
			"code":    code,
		},
	})
	return &protocol.HTTPResponse{
		StatusCode: status,
		Headers:    map[string][]string{"Content-Type": {"application/json"}},
		Body:       payload,
	}
}

func (d *Driver) resolveModelAllowance(ctx context.Context, site Site, acct *Account, inst protocol.InstanceContext, modelID string, native, freeOnly bool) (string, *protocol.HTTPResponse) {
	if !freeOnly && native {
		return "", nil
	}
	liveList, err := d.cachedOrLiveModels(ctx, site, acct, inst, false)
	if err != nil {
		if freeOnly {
			return "", jsonErrorHTTPResponse(
				http.StatusServiceUnavailable,
				fmt.Sprintf("%s 无法读取免费模型清单（%s），开启「仅使用免费模型」时拒绝发送", site.Name, err.Error()),
				"free_only_unknown",
			)
		}
		return "", nil
	}
	if freeOnly && !isModelAllowedFree(liveList, modelID) {
		return "", jsonErrorHTTPResponse(
			http.StatusNotFound,
			fmt.Sprintf("模型 %s 非免费模型，当前已开启「仅使用免费模型」开关", modelID),
			"model_not_found",
		)
	}
	for _, m := range liveList {
		if m.ID == modelID {
			return m.DefaultEffort, nil
		}
	}
	return "", nil
}

func isModelAllowedFree(list []discoveredModel, modelID string) bool {
	for _, m := range list {
		if m.ID == modelID && m.Free {
			return true
		}
	}
	return false
}

type upstreamSender struct {
	driver  *Driver
	site    Site
	acct    *Account
	req     protocol.HTTPRequest
	modelID string
	convKey string
	turnKey string
	native  bool
	renewed bool
}

func (s *upstreamSender) buildRequest(ctx context.Context, payloadObj map[string]any) (*http.Request, error) {
	rawBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	endpoint := s.site.EndpointFor(s.acct)
	targetURL := endpoint + "/v2/chat/completions"
	if s.native {
		targetURL = endpoint + "/v1/messages"
	}
	useGzip := !s.native
	wireBody, err := encodeUpstreamWireBody(rawBytes, useGzip)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, wireBody)
	if err != nil {
		return nil, err
	}
	for k, v := range s.req.Headers {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "X-Api-Key") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if useGzip {
		httpReq.Header.Set("Content-Encoding", "gzip")
	}
	signHeaders(s.site, s.acct, httpReq.Header)
	applyChatHeaders(s.site, httpReq.Header, s.modelID)
	msgID := randomHex16()
	httpReq.Header.Set("X-Conversation-Message-ID", msgID)
	httpReq.Header.Set("X-Request-ID", msgID)
	whoScope := s.acct.UID + "|" + s.acct.EnterpriseID
	if s.turnKey != "" {
		httpReq.Header.Set("X-Conversation-Request-ID", deriveID(s.driver.salt, "turn", whoScope+"|"+s.turnKey))
	} else {
		httpReq.Header.Set("X-Conversation-Request-ID", randomHex16())
	}
	if s.convKey != "" {
		httpReq.Header.Set("X-Conversation-ID", deriveID(s.driver.salt, "conv", whoScope+"|"+s.convKey))
	}
	return httpReq, nil
}

func encodeUpstreamWireBody(rawBytes []byte, useGzip bool) (io.Reader, error) {
	if !useGzip {
		return bytes.NewReader(rawBytes), nil
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawBytes); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return bytes.NewReader(gzBuf.Bytes()), nil
}

func (s *upstreamSender) sendOnce(ctx context.Context, payloadObj map[string]any) (*http.Response, error) {
	httpReq, err := s.buildRequest(ctx, payloadObj)
	if err != nil {
		return nil, err
	}
	return s.driver.client.Do(httpReq)
}

func (s *upstreamSender) sendWithAuthRetry(ctx context.Context, payloadObj map[string]any) (*http.Response, error) {
	resp, err := s.sendOnce(ctx, payloadObj)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || s.renewed || s.acct.Source == "key" || !isInvalidTokenResponse(resp) {
		return resp, nil
	}
	_ = resp.Body.Close()
	s.renewed = true
	nextAcct, rErr := s.driver.ensureFreshAccountByID(ctx, s.site, s.req.Instance.InstanceDataDir, s.acct.ID, true)
	if rErr != nil {
		return nil, rErr
	}
	s.acct = nextAcct
	return s.sendOnce(ctx, payloadObj)
}

func (s *upstreamSender) retryOnAnthropicSignature(ctx context.Context, resp *http.Response, bodyObj map[string]any) (*http.Response, error) {
	if !s.native || resp.StatusCode < 400 {
		return resp, nil
	}
	errText, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if badSignatureRe.Match(errText) && stripAllThinking(bodyObj) {
		return s.sendWithAuthRetry(ctx, bodyObj)
	}
	resp.Body = io.NopCloser(bytes.NewReader(errText))
	return resp, nil
}

func (s *upstreamSender) retryOnChatBadRequest(ctx context.Context, resp *http.Response, bodyObj map[string]any) (*http.Response, error) {
	if s.native || resp.StatusCode != http.StatusBadRequest {
		return resp, nil
	}
	errText, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if channelRefusedRe.Match(errText) {
		nextResp, nextErrText, done, err := s.retryChannelRefused(ctx, bodyObj, errText)
		if err != nil {
			return nil, err
		}
		if done {
			return nextResp, nil
		}
		errText = nextErrText
	}
	if afterToolsRefused.Match(errText) && insertReplyAfterTools(bodyObj) {
		return s.sendWithAuthRetry(ctx, bodyObj)
	}
	resp.Body = io.NopCloser(bytes.NewReader(errText))
	return resp, nil
}

func (s *upstreamSender) retryChannelRefused(ctx context.Context, bodyObj map[string]any, errText []byte) (*http.Response, []byte, bool, error) {
	if commaPauseBody(bodyObj) {
		nextResp, err := s.sendWithAuthRetry(ctx, bodyObj)
		if err != nil {
			return nil, nil, false, err
		}
		if nextResp.StatusCode != http.StatusBadRequest {
			return nextResp, nil, true, nil
		}
		errText, _ = io.ReadAll(io.LimitReader(nextResp.Body, 2*1024*1024))
		_ = nextResp.Body.Close()
	}
	if channelRefusedRe.Match(errText) && moveSystemToUser(bodyObj) {
		nextResp, err := s.sendWithAuthRetry(ctx, bodyObj)
		if err != nil {
			return nil, nil, false, err
		}
		if nextResp.StatusCode != http.StatusBadRequest {
			return nextResp, nil, true, nil
		}
		errText, _ = io.ReadAll(io.LimitReader(nextResp.Body, 2*1024*1024))
		_ = nextResp.Body.Close()
	}
	return nil, errText, false, nil
}

func decodeRequestJSONObject(raw []byte) (map[string]any, error) {
	var bodyObj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&bodyObj); err != nil {
		return nil, fmt.Errorf("invalid JSON request body: %w", err)
	}
	if bodyObj == nil {
		return nil, fmt.Errorf("invalid JSON request body: empty object")
	}
	return bodyObj, nil
}

type accountAttemptOutcome struct {
	resp       *http.Response
	tap        *extraTap
	directResp *protocol.HTTPResponse
	err        error
	failover   bool
}

func (d *Driver) tryAccountUpstream(
	ctx context.Context,
	site Site,
	instKey string,
	req protocol.HTTPRequest,
	cand Account,
	modelID string,
	native bool,
	freeOnly bool,
	hideAgent bool,
) accountAttemptOutcome {
	acct, aErr := d.ensureFreshAccountByID(ctx, site, req.Instance.InstanceDataDir, cand.ID, false)
	if aErr != nil {
		d.router.recordFailure(instKey, cand.ID, failoverAuth, 0, "凭据刷新失败", d.now())
		return accountAttemptOutcome{err: aErr, failover: true}
	}
	defaultEffort, directResp := d.resolveModelAllowance(ctx, site, acct, req.Instance, modelID, native, freeOnly)
	if directResp != nil {
		if directResp.StatusCode == http.StatusNotFound {
			return accountAttemptOutcome{directResp: directResp}
		}
		d.router.recordFailure(instKey, acct.ID, failoverServer, 0, "拉取模型清单失败", d.now())
		return accountAttemptOutcome{directResp: directResp, failover: true}
	}

	bodyObj, bErr := decodeRequestJSONObject(req.Body)
	if bErr != nil {
		return accountAttemptOutcome{err: bErr}
	}
	extraScope := ""
	convKey, turnKey := conversationAndTurnKeys(bodyObj)
	if native {
		bodyObj["stream"] = true
		stripUnsignedThinking(bodyObj)
	} else {
		prepareChatBody(bodyObj, hideAgent, defaultEffort)
		if convKey != "" && modelID != "" {
			extraScope = deriveID(d.salt, "extra", site.ID+"|"+req.Instance.InstanceID+"|"+modelID+"|"+convKey)
			d.extras.Inject(bodyObj, extraScope)
		}
	}

	resp, sendErr := d.sendForAccount(ctx, site, acct, req, modelID, convKey, turnKey, native, bodyObj)
	if sendErr != nil {
		kind := classifyTransportError(ctx, sendErr)
		if kind == failoverNone {
			return accountAttemptOutcome{err: sendErr}
		}
		d.router.recordFailure(instKey, acct.ID, kind, 0, sendErr.Error(), d.now())
		return accountAttemptOutcome{err: sendErr, failover: true}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		d.router.recordSuccess(instKey, acct.ID)
		var tap *extraTap
		if !native && extraScope != "" {
			tap = newExtraTap(d.extras, extraScope)
		}
		return accountAttemptOutcome{resp: resp, tap: tap}
	}

	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBytes))
	_ = resp.Body.Close()
	kind, retryAfter, reason := classifyUpstreamResponse(resp.StatusCode, resp.Header, errBody)
	if kind == failoverNone {
		resp.Body = io.NopCloser(bytes.NewReader(errBody))
		return accountAttemptOutcome{resp: resp}
	}
	d.router.recordFailure(instKey, acct.ID, kind, retryAfter, reason, d.now())
	return accountAttemptOutcome{
		directResp: &protocol.HTTPResponse{
			StatusCode: resp.StatusCode,
			Headers:    cloneCleanHeaders(resp.Header),
			Body:       errBody,
		},
		failover: true,
	}
}

// executeUpstream 按配置的多账号策略（顺序 / 随机 / 故障自动切换）调度请求；
// 仅在尚未向宿主下发 2xx 响应头之前触发跨号故障转移，保证流式输出绝不在中途切换账号。
func (d *Driver) executeUpstream(ctx context.Context, req protocol.HTTPRequest) (*http.Response, bool, *extraTap, *protocol.HTTPResponse, error) {
	site := d.siteForInstance(req.Instance)
	freeOnly := instanceBool(req.Instance.InstanceConfig, "freeOnly", false)
	hideAgent := instanceBool(req.Instance.InstanceConfig, "hideAgentIdentity", true)
	mode := parseRoutingMode(req.Instance.InstanceConfig)
	instKey := instanceRouterKey(req.Instance)

	probeObj, err := decodeRequestJSONObject(req.Body)
	if err != nil {
		return nil, false, nil, nil, err
	}
	modelID := firstNonEmpty(strOf(probeObj["model"]), req.ModelID)
	native := req.Protocol == "anthropic_latest" || req.Protocol == "anthropic_legacy" || strings.HasSuffix(strings.TrimSpace(req.Path), "/messages")

	candidates, err := d.planAccountsForInstance(site, req.Instance, mode)
	if err != nil {
		return nil, native, nil, nil, err
	}

	var lastFailResp *protocol.HTTPResponse
	var lastErr error
	for _, cand := range candidates {
		if ctx.Err() != nil {
			return nil, native, nil, nil, ctx.Err()
		}
		out := d.tryAccountUpstream(ctx, site, instKey, req, cand, modelID, native, freeOnly, hideAgent)
		if !out.failover {
			return out.resp, native, out.tap, out.directResp, out.err
		}
		if out.directResp != nil {
			lastFailResp = out.directResp
		}
		if out.err != nil {
			lastErr = out.err
		}
	}

	if lastFailResp != nil {
		return nil, native, nil, lastFailResp, nil
	}
	return nil, native, nil, nil, lastErr
}

func (d *Driver) sendForAccount(
	ctx context.Context,
	site Site,
	acct *Account,
	req protocol.HTTPRequest,
	modelID string,
	convKey string,
	turnKey string,
	native bool,
	bodyObj map[string]any,
) (*http.Response, error) {
	sender := &upstreamSender{
		driver:  d,
		site:    site,
		acct:    acct,
		req:     req,
		modelID: modelID,
		convKey: convKey,
		turnKey: turnKey,
		native:  native,
	}
	resp, err := sender.sendWithAuthRetry(ctx, bodyObj)
	if err != nil {
		return nil, err
	}
	resp, err = sender.retryOnAnthropicSignature(ctx, resp, bodyObj)
	if err != nil {
		return nil, err
	}
	return sender.retryOnChatBadRequest(ctx, resp, bodyObj)
}

func cloneCleanHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

func (d *Driver) ExecuteHTTP(ctx context.Context, req protocol.HTTPRequest) (protocol.HTTPResponse, error) {
	resp, native, tap, directResp, err := d.executeUpstream(ctx, req)
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	if directResp != nil {
		return *directResp, nil
	}
	defer func() { _ = resp.Body.Close() }()

	headers := cloneCleanHeaders(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBytes))
		if err != nil {
			return protocol.HTTPResponse{}, err
		}
		return protocol.HTTPResponse{StatusCode: resp.StatusCode, Headers: headers, Body: raw}, nil
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if ct == "text/event-stream" {
		collapsed, err := collapseSSE(resp.Body, native, tap)
		if err != nil {
			return protocol.HTTPResponse{}, err
		}
		headers["Content-Type"] = []string{"application/json"}
		return protocol.HTTPResponse{StatusCode: resp.StatusCode, Headers: headers, Body: collapsed}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSSEBytes))
	if err != nil {
		return protocol.HTTPResponse{}, err
	}
	return protocol.HTTPResponse{StatusCode: resp.StatusCode, Headers: headers, Body: raw}, nil
}

func (d *Driver) ExecuteHTTPStream(ctx context.Context, req protocol.HTTPRequest, w protocol.StreamWriter) error {
	resp, _, tap, directResp, err := d.executeUpstream(ctx, req)
	if err != nil {
		return err
	}
	if directResp != nil {
		if err := w.SendHead(directResp.StatusCode, directResp.Headers); err != nil {
			return err
		}
		return w.SendChunk(directResp.Body)
	}
	defer func() { _ = resp.Body.Close() }()

	headers := cloneCleanHeaders(resp.Header)
	if err := w.SendHead(resp.StatusCode, headers); err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBytes))
		if err != nil {
			return err
		}
		return w.SendChunk(raw)
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if ct == "text/event-stream" {
		return relayStream(resp.Body, tap, w)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSSEBytes))
	if err != nil {
		return err
	}
	return w.SendChunk(raw)
}
