package workbuddy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	authFileName                   = "auth.json"
	earlyRefreshWin                = 60 * time.Second
	aheadRefreshWin                = 10 * 24 * time.Hour
	longTokenLife                  = 20 * 24 * time.Hour
	agedRefreshWin                 = 24 * time.Hour
	signInTTL                      = 5 * time.Minute
	aheadRetryBase                 = 60 * time.Second
	aheadRetryMax                  = 30 * time.Minute
	defaultControlAPITimeout       = 25 * time.Second
	defaultModelConfigTimeout      = 15 * time.Second
	defaultEnterpriseModelsTimeout = 5 * time.Second
)

type Account struct {
	Source           string `json:"source"` // "browser" | "key"
	Edition          string `json:"edition,omitempty"`
	Access           string `json:"access"`
	Refresh          string `json:"refresh,omitempty"`
	ExpiresAt        int64  `json:"expiresAt,omitempty"`        // unix ms
	RefreshExpiresAt int64  `json:"refreshExpiresAt,omitempty"` // unix ms
	Domain           string `json:"domain,omitempty"`
	TokenType        string `json:"tokenType,omitempty"`
	UID              string `json:"uid,omitempty"`
	EnterpriseID     string `json:"enterpriseId,omitempty"`
	EnterpriseName   string `json:"enterpriseName,omitempty"`
	AccountLabel     string `json:"accountLabel,omitempty"`
	RevokedReason    string `json:"revokedReason,omitempty"`
	RevokedAt        int64  `json:"revokedAt,omitempty"`
}

type wbError struct {
	Message string
	Code    int
	Status  int
	Said    string
}

func (e *wbError) Error() string { return e.Message }

func isSignInGone(err error) bool {
	var wbe *wbError
	if !errors.As(err, &wbe) {
		return false
	}
	if wbe.Code == 12153 {
		return true
	}
	low := strings.ToLower(wbe.Said + " " + wbe.Message)
	return strings.Contains(low, "invalid_grant") || (wbe.Status == http.StatusUnauthorized && strings.Contains(low, "refresh token revoked"))
}

func isInvalidTokenResponse(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("WWW-Authenticate")), "invalid_token")
}

func (d *Driver) callAPI(ctx context.Context, endpoint string, site Site, method string, path string, extraHeaders map[string]string, body any) (json.RawMessage, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, d.controlAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, strings.TrimRight(endpoint, "/")+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "WorkBuddy/"+site.App)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	rawText, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var env struct {
		Code    any    `json:"code"`
		Msg     string `json:"msg"`
		Message string `json:"message"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
		Data json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(rawText, &env)
	code := parseCodeInt(env.Code)
	why := firstNonEmpty(env.Msg, env.Message)
	if why == "" && env.Error != nil {
		why = env.Error.Message
	}
	if why == "" {
		snippet := strings.TrimSpace(string(rawText))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		why = firstNonEmpty(snippet, resp.Status)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		said := env.Msg
		if said == "" {
			if code != 0 {
				said = fmt.Sprintf("error %d", code)
			} else {
				said = resp.Status
			}
		}
		codePart := ""
		if code != 0 {
			codePart = fmt.Sprintf(", code %d", code)
		}
		return nil, &wbError{
			Message: fmt.Sprintf("%s: %s (HTTP %d%s)", site.Name, why, resp.StatusCode, codePart),
			Code:    code,
			Status:  resp.StatusCode,
			Said:    said,
		}
	}
	if code != 0 {
		said := firstNonEmpty(env.Msg, fmt.Sprintf("error %d", code))
		return nil, &wbError{
			Message: fmt.Sprintf("%s: %s (%d)", site.Name, said, code),
			Code:    code,
			Status:  resp.StatusCode,
			Said:    said,
		}
	}
	return env.Data, nil
}

func parseCodeInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func authFilePath(instanceDataDir string) string {
	return filepath.Join(instanceDataDir, authFileName)
}

func readAccount(instanceDataDir string) (*Account, error) {
	if strings.TrimSpace(instanceDataDir) == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(authFilePath(instanceDataDir))
	if err != nil {
		return nil, err
	}
	var acct Account
	if err := json.Unmarshal(raw, &acct); err != nil {
		return nil, err
	}
	if strings.TrimSpace(acct.Access) == "" {
		return nil, os.ErrNotExist
	}
	return &acct, nil
}

func writeAccount(instanceDataDir string, acct *Account) error {
	if strings.TrimSpace(instanceDataDir) == "" {
		return fmt.Errorf("instanceDataDir is required")
	}
	if err := os.MkdirAll(instanceDataDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(acct, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	target := authFilePath(instanceDataDir)
	tmp := fmt.Sprintf("%s.%d.%s.tmp", target, os.Getpid(), randomHex16()[:8])
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func deleteAccount(instanceDataDir string) error {
	if strings.TrimSpace(instanceDataDir) == "" {
		return nil
	}
	err := os.Remove(authFilePath(instanceDataDir))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func parseJWTClaims(token string) (iat int64, exp int64) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return 0, 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, 0
	}
	var claims struct {
		IAT float64 `json:"iat"`
		EXP float64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return 0, 0
	}
	return int64(claims.IAT), int64(claims.EXP)
}

func mergeTokenPayload(base *Account, raw json.RawMessage, now time.Time) (*Account, error) {
	var got struct {
		AccessToken      string `json:"accessToken"`
		RefreshToken     string `json:"refreshToken"`
		Domain           string `json:"domain"`
		TokenType        string `json:"tokenType"`
		ExpiresAt        int64  `json:"expiresAt"`
		ExpiresIn        int64  `json:"expiresIn"`
		RefreshExpiresAt int64  `json:"refreshExpiresAt"`
		RefreshExpiresIn int64  `json:"refreshExpiresIn"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, err
	}
	if strings.TrimSpace(got.AccessToken) == "" {
		return nil, fmt.Errorf("WorkBuddy returned no accessToken")
	}
	out := Account{}
	if base != nil {
		out = *base
	}
	out.Access = strings.TrimSpace(got.AccessToken)
	if strings.TrimSpace(got.RefreshToken) != "" {
		out.Refresh = strings.TrimSpace(got.RefreshToken)
	}
	if strings.TrimSpace(got.Domain) != "" {
		out.Domain = strings.TrimSpace(got.Domain)
	}
	if strings.TrimSpace(got.TokenType) != "" {
		out.TokenType = strings.TrimSpace(got.TokenType)
	}
	nowMs := now.UnixMilli()
	if got.ExpiresAt > 0 {
		out.ExpiresAt = normalizeUnixMs(got.ExpiresAt)
	} else if got.ExpiresIn > 0 {
		out.ExpiresAt = nowMs + got.ExpiresIn*1000
	}
	if got.RefreshExpiresAt > 0 {
		out.RefreshExpiresAt = normalizeUnixMs(got.RefreshExpiresAt)
	} else if got.RefreshExpiresIn > 0 {
		out.RefreshExpiresAt = nowMs + got.RefreshExpiresIn*1000
	} else if strings.TrimSpace(got.RefreshToken) != "" {
		_, exp := parseJWTClaims(got.RefreshToken)
		if exp > 0 {
			out.RefreshExpiresAt = exp * 1000
		} else {
			out.RefreshExpiresAt = 0
		}
	}
	out.RevokedReason = ""
	out.RevokedAt = 0
	return &out, nil
}

func normalizeUnixMs(v int64) int64 {
	if v > 0 && v < 1e12 {
		return v * 1000
	}
	return v
}

func (a *Account) refreshable(now time.Time) bool {
	if a == nil || a.Source == "key" || strings.TrimSpace(a.Refresh) == "" {
		return false
	}
	if a.RefreshExpiresAt > 0 && now.UnixMilli() >= a.RefreshExpiresAt {
		return false
	}
	return true
}

func (a *Account) isStale(now time.Time) bool {
	return a != nil && a.ExpiresAt > 0 && now.UnixMilli() >= a.ExpiresAt-earlyRefreshWin.Milliseconds()
}

func (a *Account) needsAheadRefresh(now time.Time) bool {
	if !a.refreshable(now) {
		return false
	}
	left := time.Duration(a.ExpiresAt-now.UnixMilli()) * time.Millisecond
	if left <= 0 {
		return false
	}
	iat, exp := parseJWTClaims(a.Access)
	if iat <= 0 || exp <= iat {
		return false
	}
	life := time.Duration(exp-iat) * time.Second
	if life < longTokenLife {
		return false
	}
	age := now.Sub(time.Unix(iat, 0))
	return left <= aheadRefreshWin || age >= agedRefreshWin
}

type pendingAuthSession struct {
	ID              string
	InstanceID      string
	InstanceDataDir string
	Site            Site
	State           string
	VerificationURL string
	Deadline        time.Time
	TokenAccount    *Account // 拿到 token 后若 account 接口返回 12151 暂存，下次 poll 续接
}

type aheadBackoff struct {
	failures int
	until    time.Time
}

func (d *Driver) instanceLock(instanceDataDir string) *sync.Mutex {
	d.lockMu.Lock()
	defer d.lockMu.Unlock()
	mu := d.instanceLocks[instanceDataDir]
	if mu == nil {
		mu = &sync.Mutex{}
		d.instanceLocks[instanceDataDir] = mu
	}
	return mu
}

func (d *Driver) startBrowserSignIn(ctx context.Context, site Site, instID string, dataDir string) (*pendingAuthSession, error) {
	data, err := d.callAPI(ctx, site.Endpoint, site, http.MethodPost, "/v2/plugin/auth/state?platform="+url.QueryEscape(site.Platform), map[string]string{
		"X-No-Authorization":   "true",
		"X-No-User-Id":         "true",
		"X-No-Enterprise-Id":   "true",
		"X-No-Department-Info": "true",
	}, map[string]any{})
	if err != nil {
		return nil, err
	}
	var resp struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("%s gave invalid sign-in state: %w", site.Name, err)
	}
	if strings.TrimSpace(resp.State) == "" || strings.TrimSpace(resp.AuthURL) == "" {
		return nil, fmt.Errorf("%s gave no sign-in page", site.Name)
	}
	parsed, err := url.Parse(resp.AuthURL)
	if err != nil {
		return nil, fmt.Errorf("%s gave invalid sign-in url: %w", site.Name, err)
	}
	if parsed.Scheme != "https" && !d.allowInsecureAuthURL {
		return nil, fmt.Errorf("%s's sign-in page isn't https", site.Name)
	}
	q := parsed.Query()
	q.Set("version", site.App)
	q.Set("loginSessionId", randomHex16())
	parsed.RawQuery = q.Encode()

	sid := "wb_" + randomHex16()[:16]
	sess := &pendingAuthSession{
		ID:              sid,
		InstanceID:      instID,
		InstanceDataDir: dataDir,
		Site:            site,
		State:           resp.State,
		VerificationURL: parsed.String(),
		Deadline:        time.Now().Add(signInTTL),
	}
	d.authMu.Lock()
	d.pendingAuth[sid] = sess
	d.authMu.Unlock()
	return sess, nil
}

func (d *Driver) resolveEnterprise(ctx context.Context, site Site, acct *Account, whoUID string, whoType string, whoEntID string, whoEntName string) (string, string) {
	own := strings.TrimSpace(whoEntID)
	ownName := strings.TrimSpace(whoEntName)
	typ := strings.ToLower(strings.TrimSpace(whoType))
	if own == "" && (typ == "" || typ == "personal") {
		return "", ""
	}
	if own != "" && ownName != "" {
		return own, ownName
	}
	data, err := d.callAPI(ctx, site.EndpointFor(acct), site, http.MethodGet, "/v2/plugin/accounts", map[string]string{
		"Authorization": "Bearer " + acct.Access,
		"X-Domain":      site.DomainFor(acct),
	}, nil)
	if err != nil {
		return own, ownName
	}
	var payload struct {
		Accounts []struct {
			UID            string `json:"uid"`
			Type           string `json:"type"`
			EnterpriseID   string `json:"enterpriseId"`
			EnterpriseName string `json:"enterpriseName"`
			LastLogin      bool   `json:"lastLogin"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return own, ownName
	}
	type entry struct {
		id, name, typ string
		last          bool
	}
	var mine []entry
	for _, x := range payload.Accounts {
		if x.UID == whoUID && strings.TrimSpace(x.EnterpriseID) != "" {
			mine = append(mine, entry{
				id:   strings.TrimSpace(x.EnterpriseID),
				name: strings.TrimSpace(x.EnterpriseName),
				typ:  strings.ToLower(strings.TrimSpace(x.Type)),
				last: x.LastLogin,
			})
		}
	}
	if own != "" {
		for _, m := range mine {
			if m.id == own {
				return own, m.name
			}
		}
		return own, ownName
	}
	var same []entry
	var last []entry
	for _, m := range mine {
		if m.typ == typ {
			same = append(same, m)
		}
		if m.last {
			last = append(last, m)
		}
	}
	switch {
	case len(same) == 1:
		return same[0].id, same[0].name
	case len(last) == 1:
		return last[0].id, last[0].name
	case len(mine) == 1:
		return mine[0].id, mine[0].name
	default:
		return "", ""
	}
}

func formatAccountLabel(nickname, phone, uid, entID, entName string) string {
	person := firstNonEmpty(nickname, phone, uid)
	if entID == "" {
		return person
	}
	team := entName
	if team == "" {
		suffix := entID
		if len(suffix) > 6 {
			suffix = suffix[len(suffix)-6:]
		}
		team = "enterprise " + suffix
	}
	if person != "" {
		return person + " · " + team
	}
	return team
}

// ensureFreshAccount 加载并按需续期该实例的账号凭据；通过按实例互斥锁保证刷新令牌不会被并发消费两次。
func (d *Driver) ensureFreshAccount(ctx context.Context, site Site, dataDir string, forceRefresh bool) (*Account, error) {
	mu := d.instanceLock(dataDir)
	mu.Lock()
	defer mu.Unlock()

	acct, err := readAccount(dataDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s 尚未登录，请在供应商详情中完成账号认证", site.Name)
		}
		return nil, fmt.Errorf("读取 %s 凭据失败：%w", site.Name, err)
	}
	if acct.Source == "key" {
		return acct, nil
	}
	if acct.RevokedReason != "" {
		return nil, fmt.Errorf("%s 登录已失效（%s），请重新登录", site.Name, acct.RevokedReason)
	}

	now := time.Now()
	stale := acct.isStale(now)
	ahead := !stale && acct.needsAheadRefresh(now)
	if !forceRefresh && !stale && !ahead {
		return acct, nil
	}
	if ahead && !forceRefresh && d.isAheadBackingOff(dataDir, now) {
		return acct, nil
	}
	if !acct.refreshable(now) {
		if !forceRefresh && !stale && acct.Access != "" {
			return acct, nil
		}
		return nil, fmt.Errorf("%s 刷新令牌已过期，请重新登录", site.Name)
	}

	headers := map[string]string{
		"X-Refresh-Token":       acct.Refresh,
		"X-Auth-Refresh-Source": "plugin",
		"X-Domain":              site.DomainFor(acct),
	}
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		headers["X-Enterprise-Id"] = ent
		headers["X-Tenant-Id"] = ent
	}
	raw, err := d.callAPI(ctx, site.EndpointFor(acct), site, http.MethodPost, "/v2/plugin/auth/token/refresh", headers, map[string]any{})
	if err != nil {
		if isSignInGone(err) {
			acct.RevokedReason = err.Error()
			acct.RevokedAt = now.UnixMilli()
			_ = writeAccount(dataDir, acct)
			return nil, fmt.Errorf("%s 登录已失效（%s），请重新登录", site.Name, err.Error())
		}
		if ahead && !forceRefresh {
			d.recordAheadFailure(dataDir, now)
			return acct, nil
		}
		if !forceRefresh && acct.Access != "" && !stale {
			return acct, nil
		}
		return nil, fmt.Errorf("%s 令牌刷新失败：%w", site.Name, err)
	}
	next, err := mergeTokenPayload(acct, raw, now)
	if err != nil {
		if ahead && !forceRefresh {
			d.recordAheadFailure(dataDir, now)
			return acct, nil
		}
		return nil, err
	}
	if err := writeAccount(dataDir, next); err != nil {
		return nil, fmt.Errorf("保存刷新后的凭据失败：%w", err)
	}
	d.clearAheadFailure(dataDir)
	return next, nil
}

func (d *Driver) isAheadBackingOff(key string, now time.Time) bool {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	b, ok := d.aheadRetry[key]
	return ok && now.Before(b.until)
}

func (d *Driver) recordAheadFailure(key string, now time.Time) {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	b := d.aheadRetry[key]
	b.failures++
	wait := aheadRetryBase << min(b.failures-1, 6)
	if wait > aheadRetryMax {
		wait = aheadRetryMax
	}
	b.until = now.Add(wait)
	d.aheadRetry[key] = b
}

func (d *Driver) clearAheadFailure(key string) {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	delete(d.aheadRetry, key)
}
