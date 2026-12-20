package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/scancatalog"
)

func TestPrepareFouineReleaseLocal(t *testing.T) {
	dir := t.TempDir()
	binary, rules := filepath.Join(dir, "fouine"), filepath.Join(dir, "rules.rpack")
	for _, path := range []string{binary, rules} {
		if err := os.WriteFile(path, []byte("local artifact"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, version, binary, rules, wantError string
	}{
		{name: "both files", binary: binary, rules: rules},
		{name: "binary only", binary: binary, wantError: "rule_pack_path"},
		{name: "rules only", rules: rules, wantError: "binary_path"},
		{name: "relative binary", binary: "fouine", rules: rules, wantError: "binary_path"},
		{name: "directory", binary: binary, rules: dir, wantError: "regular file"},
		{name: "version with local files", version: "0.5.0", binary: binary, rules: rules, wantError: "cannot be combined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{cfg: config.Config{FouineScan: config.FouineScanConfig{
				Enabled: true, Version: tc.version, BinaryPath: tc.binary, RulePackPath: tc.rules,
			}}}
			err := s.prepareFouineRelease()
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("prepare error = %v, want %q", err, tc.wantError)
			}
			if s.fouineRelease != nil {
				t.Fatal("local paths populated the verified release")
			}
		})
	}
}

func TestPrepareFouineReleaseFailsClosedOffline(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		offline    bool
	}{
		{name: "Fouine offline", offline: true},
		{name: "global offline", mode: scancatalog.ModeOffline},
		{name: "global mirror", mode: scancatalog.ModeMirror},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{lifecycleCtx: t.Context(), cfg: config.Config{
				FouineScan: config.FouineScanConfig{
					Version: "0.5.0", CacheDir: t.TempDir(), Offline: tc.offline,
				},
				ScannerDistribution: scancatalog.DistributionConfig{Mode: tc.mode},
			}}
			if err := s.prepareFouineRelease(); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("empty offline cache returned %v", err)
			}
			if s.fouineRelease != nil || s.cfg.FouineScan.BinaryPath != "" || s.cfg.FouineScan.RulePackPath != "" {
				t.Fatal("failed verification exposed release assets")
			}
		})
	}
}
