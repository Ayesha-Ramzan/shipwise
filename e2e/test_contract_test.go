//go:build e2e

package e2e

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/fixproof"
)

func TestLocalAPIContract(t *testing.T) {
	root := filepath.Join("..", "testdata", "fixtures", "local-api-contract")
	code, output := runShipwise(t, time.Minute, "test", "--baseline", "--format", "json", root)
	var report struct {
		Tests    []fixproof.Step `json:"tests"`
		Baseline json.RawMessage `json:"baseline"`
	}
	if err := json.Unmarshal([]byte(output), &report); err != nil || code != 0 {
		t.Fatalf("test exit %d, parse error %v\n%s", code, err, output)
	}
	if len(report.Baseline) != 0 || len(report.Tests) != 1 ||
		report.Tests[0].Status != engine.StatusPass || report.Tests[0].Passed < 3 {
		t.Fatalf("expected the existing validation tests to run: %s", output)
	}
}
