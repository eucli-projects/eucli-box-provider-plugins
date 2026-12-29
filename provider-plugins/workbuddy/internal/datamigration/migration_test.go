package datamigration

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunDataMigrationInitializesAndStaysIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var out1 bytes.Buffer
	if code := Run([]string{Flag, dir}, "2.0.0", &out1); code != 0 {
		t.Fatalf("first run code=%d out=%s", code, out1.String())
	}
	var res1 Result
	if err := json.Unmarshal(out1.Bytes(), &res1); err != nil || res1.Status != "success" || res1.MigrationState != "data-unchanged" {
		t.Fatalf("res1 = %#v err=%v", res1, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data-version.json")); err != nil {
		t.Fatalf("data-version.json missing: %v", err)
	}

	var out2 bytes.Buffer
	if code := Run([]string{Flag, dir}, "2.0.0", &out2); code != 0 {
		t.Fatalf("second run code=%d out=%s", code, out2.String())
	}
	var res2 Result
	if err := json.Unmarshal(out2.Bytes(), &res2); err != nil || res2.Status != "success" || res2.MigrationState != "data-unchanged" {
		t.Fatalf("res2 = %#v err=%v", res2, err)
	}
}

func TestRunDataMigrationUpgradesV1SingleAccountToV2MultiAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(dir, "instances", "inst-browser"), 0o755); err != nil {
		t.Fatalf("mkdir inst-browser: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "instances", "inst-key"), 0o755); err != nil {
		t.Fatalf("mkdir inst-key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data-version.json"), []byte(`{"dataVersion":"1.0.0"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write data-version.json: %v", err)
	}
	legacyBrowser := `{"source":"browser","edition":"china","access":"tok-browser-1","refresh":"ref-1","uid":"u-100","accountLabel":"Alice"}`
	legacyKey := `{"source":"key","edition":"intl","access":"key-demo-1","uid":"anonymous_1","accountLabel":"WorkBuddy Key"}`
	if err := os.WriteFile(filepath.Join(dir, "instances", "inst-browser", "auth.json"), []byte(legacyBrowser), 0o600); err != nil {
		t.Fatalf("write legacy browser auth: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "instances", "inst-key", "auth.json"), []byte(legacyKey), 0o600); err != nil {
		t.Fatalf("write legacy key auth: %v", err)
	}

	var out bytes.Buffer
	if code := Run([]string{Flag, dir}, "2.0.0", &out); code != 0 {
		t.Fatalf("migrate 1.0.0->2.0.0 failed: code=%d out=%s", code, out.String())
	}
	var res Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Status != "success" || res.MigrationState != "migrated" || res.From != "1.0.0" || res.To != "2.0.0" {
		t.Fatalf("unexpected migration result: %#v err=%v", res, err)
	}

	rawB, err := os.ReadFile(filepath.Join(dir, "instances", "inst-browser", "auth.json"))
	if err != nil {
		t.Fatalf("read migrated browser auth: %v", err)
	}
	var storeB struct {
		Version         int              `json:"version"`
		ActiveAccountID string           `json:"activeAccountId"`
		Accounts        []map[string]any `json:"accounts"`
	}
	if err := json.Unmarshal(rawB, &storeB); err != nil {
		t.Fatalf("parse migrated browser auth: %v", err)
	}
	if storeB.Version != 2 || storeB.ActiveAccountID == "" || len(storeB.Accounts) != 1 {
		t.Fatalf("unexpected migrated browser store: %#v", storeB)
	}
	if storeB.Accounts[0]["id"] != storeB.ActiveAccountID || storeB.Accounts[0]["access"] != "tok-browser-1" || storeB.Accounts[0]["accountLabel"] != "Alice" {
		t.Fatalf("migrated account lost data: %#v", storeB.Accounts[0])
	}

	// 二次重跑保持幂等。
	var out2 bytes.Buffer
	if code := Run([]string{Flag, dir}, "2.0.0", &out2); code != 0 {
		t.Fatalf("idempotent re-run failed: code=%d out=%s", code, out2.String())
	}
	var res2 Result
	if err := json.Unmarshal(out2.Bytes(), &res2); err != nil || res2.MigrationState != "data-unchanged" {
		t.Fatalf("expected data-unchanged on second run, got %#v", res2)
	}
}

func TestRunDataMigrationRollsBackOnCorruptedInstanceFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	instA := filepath.Join(dir, "instances", "a-good")
	instB := filepath.Join(dir, "instances", "b-corrupt")
	_ = os.MkdirAll(instA, 0o755)
	_ = os.MkdirAll(instB, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "data-version.json"), []byte(`{"dataVersion":"1.0.0"}`+"\n"), 0o600)
	origA := `{"source":"browser","edition":"china","access":"tok-good","uid":"u-good","accountLabel":"Good"}`
	_ = os.WriteFile(filepath.Join(instA, "auth.json"), []byte(origA), 0o600)
	_ = os.WriteFile(filepath.Join(instB, "auth.json"), []byte(`{broken json`), 0o600)

	var out bytes.Buffer
	if code := Run([]string{Flag, dir}, "2.0.0", &out); code == 0 {
		t.Fatalf("expected migration failure on corrupted auth.json, out=%s", out.String())
	}

	// 已迁移的 a-good 必须被完整回滚，且 data-version.json 仍停留在 1.0.0。
	afterA, _ := os.ReadFile(filepath.Join(instA, "auth.json"))
	if string(afterA) != origA {
		t.Fatalf("expected a-good rolled back to original v1 content, got %s", string(afterA))
	}
	verBytes, _ := os.ReadFile(filepath.Join(dir, "data-version.json"))
	if !bytes.Contains(verBytes, []byte(`"1.0.0"`)) {
		t.Fatalf("expected data-version.json to remain 1.0.0 on rollback, got %s", string(verBytes))
	}
}
