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
	if code := Run([]string{Flag, dir}, "1.0.0", &out1); code != 0 {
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
	if code := Run([]string{Flag, dir}, "1.0.0", &out2); code != 0 {
		t.Fatalf("second run code=%d out=%s", code, out2.String())
	}
}
