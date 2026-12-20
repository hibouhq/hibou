package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hibouhq/hibou/internal/fouinerelease"
	"github.com/hibouhq/hibou/internal/scancatalog"
)

const fouineReleaseTimeout = 4 * time.Minute

// prepareFouineRelease runs before the server accepts requests or claims scan
// jobs. The scan loop and download routes then use the same release snapshot.
func (s *Server) prepareFouineRelease() error {
	cfg := &s.cfg.FouineScan
	if !cfg.Enabled && cfg.Version == "" {
		return nil
	}
	if cfg.BinaryPath != "" || cfg.RulePackPath != "" {
		if cfg.Version != "" {
			return errors.New("fouine_scan.version cannot be combined with local binary and rule pack paths")
		}
		if err := validateLocalFouinePath("binary_path", cfg.BinaryPath); err != nil {
			return err
		}
		// Local paths are explicitly trusted by the operator. They are used
		// for scans only. Download routes require a verified release.
		return validateLocalFouinePath("rule_pack_path", cfg.RulePackPath)
	}

	baseCtx := s.lifecycleCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, fouineReleaseTimeout)
	defer cancel()
	mode := s.cfg.ScannerDistribution.Normalize().Mode
	release, err := fouinerelease.Prepare(ctx, fouinerelease.Options{
		Version:  cfg.Version,
		CacheDir: cfg.CacheDir,
		Offline:  cfg.Offline || mode == scancatalog.ModeMirror || mode == scancatalog.ModeOffline,
	})
	if err != nil {
		return fmt.Errorf("prepare Fouine release: %w", err)
	}
	s.fouineRelease = release
	cfg.BinaryPath = release.BinaryPath
	cfg.RulePackPath = release.RulePackPath
	s.log.Info().Str("version", release.Version).Msg("verified Fouine release ready")
	return nil
}

func validateLocalFouinePath(field, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("fouine_scan.%s must be an absolute path when using a local Fouine installation", field)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("read fouine_scan.%s: %w", field, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("fouine_scan.%s must be a regular file", field)
	}
	return nil
}
