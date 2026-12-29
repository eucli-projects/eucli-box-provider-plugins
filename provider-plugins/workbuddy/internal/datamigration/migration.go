package datamigration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	Flag               = "--data-migration"
	legacyVersionV1    = "1.0.0"
	multiAccountV2     = "2.0.0"
	accountStoreV2Code = 2
)

type Result struct {
	Status         string `json:"status"`
	MigrationState string `json:"migrationState,omitempty"`
	From           string `json:"from,omitempty"`
	To             string `json:"to,omitempty"`
	Error          string `json:"error,omitempty"`
}

type versionRecord struct {
	DataVersion string `json:"dataVersion"`
}

func IsMode(args []string) bool {
	return len(args) > 0 && args[0] == Flag
}

func Run(args []string, targetVersion string, output io.Writer) int {
	if len(args) != 2 || args[0] != Flag || strings.TrimSpace(args[1]) == "" {
		return report(output, Result{Status: "failed", Error: "data migration requires exactly one data directory argument"})
	}
	dataDir := strings.TrimSpace(args[1])
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return report(output, Result{Status: "failed", Error: fmt.Sprintf("prepare data directory: %v", err)})
	}
	versionFile := filepath.Join(dataDir, "data-version.json")
	current := ""
	if raw, err := os.ReadFile(versionFile); err == nil {
		var rec versionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return report(output, Result{Status: "failed", Error: fmt.Sprintf("parse data-version.json: %v", err)})
		}
		current = strings.TrimSpace(rec.DataVersion)
	} else if !os.IsNotExist(err) {
		return report(output, Result{Status: "failed", Error: fmt.Sprintf("read data-version.json: %v", err)})
	}

	if current == targetVersion {
		return report(output, Result{Status: "success", MigrationState: "data-unchanged", From: current, To: targetVersion})
	}
	if current == "" {
		if err := writeAtomicJSON(versionFile, versionRecord{DataVersion: targetVersion}); err != nil {
			return report(output, Result{Status: "failed", Error: fmt.Sprintf("write data-version.json: %v", err)})
		}
		return report(output, Result{Status: "success", MigrationState: "data-unchanged", From: targetVersion, To: targetVersion})
	}
	if current == legacyVersionV1 && targetVersion == multiAccountV2 {
		if err := migrateV1ToV2(dataDir); err != nil {
			return report(output, Result{Status: "failed", From: current, To: targetVersion, Error: err.Error()})
		}
		if err := writeAtomicJSON(versionFile, versionRecord{DataVersion: targetVersion}); err != nil {
			return report(output, Result{Status: "failed", From: current, To: targetVersion, Error: fmt.Sprintf("write data-version.json: %v", err)})
		}
		return report(output, Result{Status: "success", MigrationState: "migrated", From: current, To: targetVersion})
	}
	return report(output, Result{Status: "failed", Error: fmt.Sprintf("unsupported data version %q (target %q)", current, targetVersion)})
}

type fileBackup struct {
	path string
	raw  []byte
}

// migrateV1ToV2 将 <dataDir>/instances/*/auth.json 中的旧版单账号平铺结构原子升级为 v2 多账号池；
// 任一实例文件解析或落盘失败时回滚全部已改写文件，避免留下半迁移脏状态。
func migrateV1ToV2(dataDir string) error {
	instancesDir := filepath.Join(dataDir, "instances")
	entries, err := os.ReadDir(instancesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read instances dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	backups := make([]fileBackup, 0, len(names))
	rollback := func() {
		for i := len(backups) - 1; i >= 0; i-- {
			_ = writeAtomicBytes(backups[i].path, backups[i].raw)
		}
	}

	for _, name := range names {
		authPath := filepath.Join(instancesDir, name, "auth.json")
		raw, err := os.ReadFile(authPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			rollback()
			return fmt.Errorf("read %s: %w", authPath, err)
		}
		upgraded, changed, err := upgradeLegacyAuthJSON(raw)
		if err != nil {
			rollback()
			return fmt.Errorf("upgrade %s: %w", authPath, err)
		}
		if !changed {
			continue
		}
		backups = append(backups, fileBackup{path: authPath, raw: raw})
		if err := writeAtomicJSON(authPath, upgraded); err != nil {
			rollback()
			return fmt.Errorf("write %s: %w", authPath, err)
		}
	}
	return nil
}

func upgradeLegacyAuthJSON(raw []byte) (map[string]any, bool, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false, err
	}
	if obj == nil {
		return nil, false, fmt.Errorf("auth.json must be a JSON object")
	}
	if ver, ok := obj["version"].(float64); ok && int(ver) >= accountStoreV2Code {
		if _, hasAccounts := obj["accounts"]; hasAccounts {
			return obj, false, nil
		}
	}
	access, _ := obj["access"].(string)
	if strings.TrimSpace(access) == "" {
		return map[string]any{
			"version":  accountStoreV2Code,
			"accounts": []any{},
		}, true, nil
	}
	id := deriveMigratedAccountID(obj)
	obj["id"] = id
	return map[string]any{
		"version":         accountStoreV2Code,
		"activeAccountId": id,
		"accounts":        []any{obj},
	}, true, nil
}

func deriveMigratedAccountID(acct map[string]any) string {
	if existing, _ := acct["id"].(string); strings.TrimSpace(existing) != "" {
		return strings.TrimSpace(existing)
	}
	source, _ := acct["source"].(string)
	edition, _ := acct["edition"].(string)
	access, _ := acct["access"].(string)
	uid, _ := acct["uid"].(string)
	entID, _ := acct["enterpriseId"].(string)
	label, _ := acct["accountLabel"].(string)
	if strings.TrimSpace(source) == "key" {
		sum := sha256.Sum256([]byte("key|" + strings.TrimSpace(edition) + "|" + strings.TrimSpace(access)))
		return "wbk_" + hex.EncodeToString(sum[:])[:12]
	}
	identity := strings.TrimSpace(uid)
	if identity == "" {
		identity = strings.TrimSpace(label)
	}
	if identity == "" {
		identity = strings.TrimSpace(access)
	}
	sum := sha256.Sum256([]byte("browser|" + strings.TrimSpace(edition) + "|" + identity + "|" + strings.TrimSpace(entID)))
	return "wb_" + hex.EncodeToString(sum[:])[:12]
}

func writeAtomicJSON(path string, value any) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	return writeAtomicBytes(path, payload)
}

func writeAtomicBytes(path string, payload []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func report(output io.Writer, res Result) int {
	if err := json.NewEncoder(output).Encode(res); err != nil {
		return 2
	}
	if res.Status != "success" {
		return 1
	}
	return 0
}
