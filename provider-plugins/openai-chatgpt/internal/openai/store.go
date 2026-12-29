package openai

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	accountsFileName  = "accounts.enc"
	storeStateVersion = 1
)

// SecretProtector 负责本地凭据落盘加密与解密。
type SecretProtector interface {
	Format() string
	Protect(plain []byte) ([]byte, error)
	Unprotect(cipher []byte) ([]byte, error)
}

type encryptedEnvelope struct {
	Version int    `json:"version"`
	Format  string `json:"format"`
	Payload string `json:"payload"`
}

// StoredState 保存单个供应商实例内全部已登录 ChatGPT 账号以及当前生效账号。
type StoredState struct {
	Version         int             `json:"version"`
	ActiveAccountID string          `json:"activeAccountId,omitempty"`
	Accounts        []StoredAccount `json:"accounts,omitempty"`
}

// StoredAccount 保存单个 ChatGPT 账号的 OAuth 注册与令牌状态（仅落加密文件，永不出插件）。
type StoredAccount struct {
	ID              string   `json:"id"`
	Subject         string   `json:"subject"`
	ClientID        string   `json:"clientId"`
	Email           string   `json:"email,omitempty"`
	Name            string   `json:"name,omitempty"`
	Label           string   `json:"label"`
	MethodID        string   `json:"methodId"`
	Scopes          []string `json:"scopes,omitempty"`
	AccessToken     string   `json:"accessToken"`
	RefreshToken    string   `json:"refreshToken,omitempty"`
	ExpiresAt       int64    `json:"expiresAt,omitempty"`
	EarliestRefresh int64    `json:"earliestRefresh,omitempty"`
	NeedsReauth     bool     `json:"needsReauth,omitempty"`
	ErrorMessage    string   `json:"errorMessage,omitempty"`
	SavedAt         string   `json:"savedAt,omitempty"`
}

func (a *StoredAccount) isStale(now time.Time) bool {
	return a != nil && a.ExpiresAt > 0 && now.UnixMilli() >= a.ExpiresAt-earlyRefreshWindow.Milliseconds()
}

func (a *StoredAccount) refreshable() bool {
	return a != nil && strings.TrimSpace(a.RefreshToken) != "" && strings.TrimSpace(a.ClientID) != ""
}

func (a *StoredAccount) displayLabel() string {
	return firstNonEmpty(a.Label, a.Name, a.Email, a.ID)
}

func (a *StoredAccount) expiresRFC3339() string {
	if a == nil || a.ExpiresAt <= 0 {
		return ""
	}
	return time.UnixMilli(a.ExpiresAt).UTC().Format(time.RFC3339)
}

func accountsFilePath(instanceDataDir string) string {
	return filepath.Join(instanceDataDir, accountsFileName)
}

func (d *Driver) readState(instanceDataDir string) (*StoredState, error) {
	if strings.TrimSpace(instanceDataDir) == "" {
		return &StoredState{Version: storeStateVersion}, nil
	}
	raw, err := os.ReadFile(accountsFilePath(instanceDataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &StoredState{Version: storeStateVersion}, nil
		}
		return nil, fmt.Errorf("读取账号凭据文件失败: %w", err)
	}
	var env encryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("解析账号凭据信封失败: %w", err)
	}
	if env.Version != storeStateVersion {
		return nil, fmt.Errorf("不支持的账号凭据版本: %d", env.Version)
	}
	if env.Format != d.protector.Format() {
		return nil, fmt.Errorf("账号凭据加密格式不匹配: 文件=%q 当前=%q", env.Format, d.protector.Format())
	}
	cipherBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("解码账号凭据密文失败: %w", err)
	}
	plain, err := d.protector.Unprotect(cipherBytes)
	if err != nil {
		return nil, err
	}
	var st StoredState
	if err := json.Unmarshal(plain, &st); err != nil {
		return nil, fmt.Errorf("解析账号凭据内容失败: %w", err)
	}
	if st.Version == 0 {
		st.Version = storeStateVersion
	}
	return &st, nil
}

func (d *Driver) writeState(instanceDataDir string, st *StoredState) error {
	if strings.TrimSpace(instanceDataDir) == "" {
		return fmt.Errorf("instanceDataDir is required")
	}
	if err := os.MkdirAll(instanceDataDir, 0o700); err != nil {
		return err
	}
	if st.Version == 0 {
		st.Version = storeStateVersion
	}
	plain, err := json.Marshal(st)
	if err != nil {
		return err
	}
	cipherBytes, err := d.protector.Protect(plain)
	if err != nil {
		return err
	}
	env := encryptedEnvelope{
		Version: storeStateVersion,
		Format:  d.protector.Format(),
		Payload: base64.StdEncoding.EncodeToString(cipherBytes),
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	target := accountsFilePath(instanceDataDir)
	tmp := fmt.Sprintf("%s.%d.%s.tmp", target, os.Getpid(), randomHex(8))
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (st *StoredState) findAccount(accountID string) (*StoredAccount, int) {
	target := strings.TrimSpace(accountID)
	if target == "" {
		return nil, -1
	}
	for i := range st.Accounts {
		if st.Accounts[i].ID == target {
			return &st.Accounts[i], i
		}
	}
	return nil, -1
}

func (st *StoredState) findBySubject(subject string) (*StoredAccount, int) {
	target := strings.TrimSpace(subject)
	if target == "" {
		return nil, -1
	}
	for i := range st.Accounts {
		if st.Accounts[i].Subject == target {
			return &st.Accounts[i], i
		}
	}
	return nil, -1
}

func (st *StoredState) activeAccount() (*StoredAccount, int) {
	return st.findAccount(st.ActiveAccountID)
}

// upsertAccount 按 OIDC subject 去重保存账号：
// 若当前没有有效生效账号，自动将新登录账号设为生效；否则保持现有生效账号不变，由用户手动切换。
func (st *StoredState) upsertAccount(incoming StoredAccount) (StoredAccount, bool) {
	if existing, idx := st.findBySubject(incoming.Subject); idx >= 0 {
		incoming.ID = existing.ID
		st.Accounts[idx] = incoming
		if st.ActiveAccountID == "" {
			st.ActiveAccountID = incoming.ID
			return incoming, true
		}
		return incoming, st.ActiveAccountID == incoming.ID
	}
	if strings.TrimSpace(incoming.ID) == "" {
		incoming.ID = "oai_" + randomHex(8)
	}
	st.Accounts = append(st.Accounts, incoming)
	active, _ := st.activeAccount()
	if active == nil || active.NeedsReauth {
		st.ActiveAccountID = incoming.ID
		return incoming, true
	}
	return incoming, false
}

// removeAccount 注销指定账号；若移除的是当前生效账号，不静默切往其他账号，清空 ActiveAccountID。
func (st *StoredState) removeAccount(accountID string) (StoredAccount, bool) {
	existing, idx := st.findAccount(accountID)
	if idx < 0 {
		return StoredAccount{}, false
	}
	removed := *existing
	st.Accounts = append(st.Accounts[:idx], st.Accounts[idx+1:]...)
	if st.ActiveAccountID == removed.ID {
		st.ActiveAccountID = ""
	}
	return removed, true
}

func (st *StoredState) buildAuthResult(status string, sessionID string, message string, now time.Time) protocol.AuthResult {
	accounts := make([]protocol.AuthAccount, 0, len(st.Accounts))
	var activeSummary *protocol.AuthAccount
	for i := range st.Accounts {
		acct := &st.Accounts[i]
		isActive := st.ActiveAccountID != "" && acct.ID == st.ActiveAccountID
		needsReauth := acct.NeedsReauth || (acct.isStale(now) && !acct.refreshable())
		itemMsg := strings.TrimSpace(acct.ErrorMessage)
		if needsReauth && itemMsg == "" {
			itemMsg = "令牌已过期，请重新登录"
		}
		entry := protocol.AuthAccount{
			ID:          acct.ID,
			Label:       acct.displayLabel(),
			Email:       acct.Email,
			MethodID:    firstNonEmpty(acct.MethodID, authMethodChatGPTOAuth),
			Active:      isActive,
			ExpiresAt:   acct.expiresRFC3339(),
			NeedsReauth: needsReauth,
			Message:     itemMsg,
		}
		accounts = append(accounts, entry)
		if isActive {
			cp := entry
			activeSummary = &cp
		}
	}
	res := protocol.AuthResult{
		Status:          status,
		AuthSessionID:   sessionID,
		MethodID:        authMethodChatGPTOAuth,
		ActiveAccountID: st.ActiveAccountID,
		Accounts:        accounts,
		Message:         strings.TrimSpace(message),
	}
	if activeSummary != nil {
		res.Authenticated = !activeSummary.NeedsReauth
		res.AccountLabel = activeSummary.Label
		res.MethodID = activeSummary.MethodID
		res.ExpiresAt = activeSummary.ExpiresAt
		res.NeedsReauth = activeSummary.NeedsReauth
		if res.Message == "" {
			res.Message = activeSummary.Message
		}
	} else if len(accounts) > 0 && res.Message == "" {
		res.Message = "已保存账号，请在账号列表中手动选择一个设为生效"
	}
	return res
}

func randomHex(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func randomBase64URL(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
