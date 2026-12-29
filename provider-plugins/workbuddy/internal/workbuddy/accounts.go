package workbuddy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
)

const accountStoreVersion = 2

// AccountStore 是 WorkBuddy 单供应商实例内的 v2 多账号持久化容器：
// 同一实例可保存多个浏览器账号与 API Key 账号，支持指定首选生效账号并按策略调度。
type AccountStore struct {
	Version         int       `json:"version"`
	ActiveAccountID string    `json:"activeAccountId,omitempty"`
	Accounts        []Account `json:"accounts"`
}

func deriveAccountID(acct *Account) string {
	if acct == nil {
		return ""
	}
	if existing := strings.TrimSpace(acct.ID); existing != "" {
		return existing
	}
	edition := strings.TrimSpace(acct.Edition)
	if acct.Source == "key" {
		sum := sha256.Sum256([]byte("key|" + edition + "|" + strings.TrimSpace(acct.Access)))
		return "wbk_" + hex.EncodeToString(sum[:])[:12]
	}
	identity := firstNonEmpty(acct.UID, acct.AccountLabel, acct.Access)
	sum := sha256.Sum256([]byte("browser|" + edition + "|" + identity + "|" + strings.TrimSpace(acct.EnterpriseID)))
	return "wb_" + hex.EncodeToString(sum[:])[:12]
}

func (a *Account) methodID() string {
	if a != nil && a.Source == "key" {
		return "api_key"
	}
	return "browser"
}

func (a *Account) needsReauth(now time.Time) bool {
	if a == nil || strings.TrimSpace(a.Access) == "" {
		return true
	}
	if strings.TrimSpace(a.RevokedReason) != "" {
		return true
	}
	return a.Source != "key" && a.isStale(now) && !a.refreshable(now)
}

func (a *Account) displayLabel(site Site) string {
	if a == nil {
		return site.Name
	}
	return firstNonEmpty(a.AccountLabel, a.UID, a.ID, site.Name)
}

func (a *Account) expiresAtRFC3339() string {
	if a == nil || a.ExpiresAt <= 0 {
		return ""
	}
	return time.UnixMilli(a.ExpiresAt).UTC().Format(time.RFC3339)
}

// readAccountStore 读取实例账号池；兼容旧版 v1 平铺单账号 auth.json 的读时自动升级。
func readAccountStore(instanceDataDir string) (*AccountStore, error) {
	if strings.TrimSpace(instanceDataDir) == "" {
		return &AccountStore{Version: accountStoreVersion}, nil
	}
	raw, err := os.ReadFile(authFilePath(instanceDataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return &AccountStore{Version: accountStoreVersion}, nil
		}
		return nil, err
	}
	var envelope struct {
		Version         int       `json:"version"`
		ActiveAccountID string    `json:"activeAccountId"`
		Accounts        []Account `json:"accounts"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	if envelope.Version >= accountStoreVersion {
		store := &AccountStore{
			Version:         accountStoreVersion,
			ActiveAccountID: strings.TrimSpace(envelope.ActiveAccountID),
			Accounts:        make([]Account, 0, len(envelope.Accounts)),
		}
		for _, acct := range envelope.Accounts {
			if strings.TrimSpace(acct.Access) == "" {
				continue
			}
			acct.ID = deriveAccountID(&acct)
			store.Accounts = append(store.Accounts, acct)
		}
		store.normalizeActive()
		return store, nil
	}
	// 兼容 v1 平铺单账号结构。
	var legacy Account
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, err
	}
	store := &AccountStore{Version: accountStoreVersion}
	if strings.TrimSpace(legacy.Access) != "" {
		legacy.ID = deriveAccountID(&legacy)
		store.Accounts = []Account{legacy}
		store.ActiveAccountID = legacy.ID
	}
	return store, nil
}

func writeAccountStore(instanceDataDir string, store *AccountStore) error {
	if strings.TrimSpace(instanceDataDir) == "" {
		return fmt.Errorf("instanceDataDir is required")
	}
	if err := os.MkdirAll(instanceDataDir, 0o700); err != nil {
		return err
	}
	if store == nil {
		store = &AccountStore{Version: accountStoreVersion}
	}
	store.Version = accountStoreVersion
	store.normalizeActive()
	raw, err := json.MarshalIndent(store, "", "  ")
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

func deleteAccountStore(instanceDataDir string) error {
	if strings.TrimSpace(instanceDataDir) == "" {
		return nil
	}
	err := os.Remove(authFilePath(instanceDataDir))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *AccountStore) normalizeActive() {
	if s == nil || len(s.Accounts) == 0 {
		if s != nil {
			s.ActiveAccountID = ""
		}
		return
	}
	if _, idx := s.findAccount(s.ActiveAccountID); idx >= 0 {
		return
	}
	s.ActiveAccountID = s.Accounts[0].ID
}

func (s *AccountStore) findAccount(accountID string) (*Account, int) {
	if s == nil {
		return nil, -1
	}
	target := strings.TrimSpace(accountID)
	if target == "" {
		return nil, -1
	}
	for i := range s.Accounts {
		if s.Accounts[i].ID == target {
			return &s.Accounts[i], i
		}
	}
	return nil, -1
}

// upsertAccount 按稳定账号 ID 去重更新或追加；首号自动设为生效，后续追加不抢占现有生效号。
func (s *AccountStore) upsertAccount(acct Account) string {
	acct.ID = deriveAccountID(&acct)
	if _, idx := s.findAccount(acct.ID); idx >= 0 {
		s.Accounts[idx] = acct
	} else {
		s.Accounts = append(s.Accounts, acct)
	}
	if s.ActiveAccountID == "" {
		s.ActiveAccountID = acct.ID
	} else {
		s.normalizeActive()
	}
	return acct.ID
}

// removeAccount 移除指定账号；若移除的正好是当前生效号，优先顺延到首个健康账号保证池子持续可用。
func (s *AccountStore) removeAccount(accountID string, now time.Time) (Account, bool) {
	acct, idx := s.findAccount(accountID)
	if idx < 0 || acct == nil {
		return Account{}, false
	}
	removed := *acct
	s.Accounts = append(s.Accounts[:idx], s.Accounts[idx+1:]...)
	if s.ActiveAccountID == removed.ID {
		s.ActiveAccountID = ""
		for i := range s.Accounts {
			if !s.Accounts[i].needsReauth(now) {
				s.ActiveAccountID = s.Accounts[i].ID
				break
			}
		}
		s.normalizeActive()
	}
	return removed, true
}

func (s *AccountStore) buildAuthResult(
	site Site,
	status string,
	authSessionID string,
	methodID string,
	extraMessage string,
	now time.Time,
	mode RoutingMode,
	cooldowns map[string]accountCooldownView,
) protocol.AuthResult {
	res := protocol.AuthResult{
		Status:        status,
		AuthSessionID: authSessionID,
		MethodID:      methodID,
	}
	if s == nil || len(s.Accounts) == 0 {
		res.Message = extraMessage
		return res
	}
	s.normalizeActive()
	res.ActiveAccountID = s.ActiveAccountID
	res.Accounts = make([]protocol.AuthAccount, 0, len(s.Accounts))

	healthyCount := 0
	var activeAcct *Account
	for i := range s.Accounts {
		acct := &s.Accounts[i]
		reauth := acct.needsReauth(now)
		if !reauth {
			healthyCount++
		}
		isActive := acct.ID == s.ActiveAccountID
		if isActive {
			activeAcct = acct
		}
		acctMsg := ""
		if reauth {
			if acct.RevokedReason != "" {
				acctMsg = "凭据已失效，请重新登录：" + acct.RevokedReason
			} else {
				acctMsg = "刷新令牌已过期，请重新登录"
			}
		} else if cd, ok := cooldowns[acct.ID]; ok && cd.Remaining > 0 {
			acctMsg = fmt.Sprintf("冷却中（约 %ds 后恢复：%s）", max(1, int(cd.Remaining.Round(time.Second)/time.Second)), cd.Reason)
		}
		res.Accounts = append(res.Accounts, protocol.AuthAccount{
			ID:          acct.ID,
			Label:       acct.displayLabel(site),
			MethodID:    acct.methodID(),
			Active:      isActive,
			ExpiresAt:   acct.expiresAtRFC3339(),
			NeedsReauth: reauth,
			Message:     acctMsg,
		})
	}

	res.Authenticated = healthyCount > 0
	res.NeedsReauth = healthyCount == 0
	if activeAcct != nil {
		res.AccountLabel = activeAcct.displayLabel(site)
		if res.MethodID == "" {
			res.MethodID = activeAcct.methodID()
		}
		res.ExpiresAt = activeAcct.expiresAtRFC3339()
	}

	summary := ""
	if len(s.Accounts) > 1 {
		summary = fmt.Sprintf("共 %d 个账号（%d 个可用）· 调度模式：%s", len(s.Accounts), healthyCount, routingModeLabel(mode))
	} else if res.NeedsReauth && len(res.Accounts) > 0 {
		summary = res.Accounts[0].Message
	}
	res.Message = firstNonEmpty(extraMessage, summary)
	return res
}
