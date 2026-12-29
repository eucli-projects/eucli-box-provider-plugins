package datamigration

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDataMigrationInitializesAndStaysIdempotent(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	if code := Run([]string{Flag, dir}, "1.0.0", &buf); code != 0 {
		t.Fatalf("first Run code=%d out=%s", code, buf.String())
	}
	var res Result
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil || res.Status != "success" || res.MigrationState != "data-unchanged" {
		t.Fatalf("unexpected first result: %+v err=%v", res, err)
	}

	buf.Reset()
	if code := Run([]string{Flag, dir}, "1.0.0", &buf); code != 0 {
		t.Fatalf("second Run code=%d out=%s", code, buf.String())
	}

	if err := os.WriteFile(filepath.Join(dir, "data-version.json"), []byte(`{"dataVersion":"9.9.9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if code := Run([]string{Flag, dir}, "1.0.0", &buf); code == 0 {
		t.Fatalf("expected unsupported version to fail, got out=%s", buf.String())
	}
}
