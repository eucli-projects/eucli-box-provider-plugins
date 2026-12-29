package datamigration

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const Flag = "--data-migration"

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
	if current != "" {
		return report(output, Result{Status: "failed", Error: fmt.Sprintf("unsupported data version %q (target %q)", current, targetVersion)})
	}
	if err := writeAtomicJSON(versionFile, versionRecord{DataVersion: targetVersion}); err != nil {
		return report(output, Result{Status: "failed", Error: fmt.Sprintf("write data-version.json: %v", err)})
	}
	return report(output, Result{Status: "success", MigrationState: "data-unchanged", From: targetVersion, To: targetVersion})
}

func writeAtomicJSON(path string, value any) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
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
