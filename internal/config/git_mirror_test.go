package config

import (
	"strings"
	"testing"
)

func TestLoadGitMirror(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.GitMirror.Dir != "" || cfg.GitMirror.MaxBytes != 5<<30 {
		t.Fatalf("defaults = %+v, want disabled with a 5 GiB budget", cfg.GitMirror)
	}

	t.Run("explicit_max_bytes", func(t *testing.T) {
		t.Setenv("HIBOU_GIT_MIRROR_DIR", "/scratch/gitmirror")
		t.Setenv("HIBOU_GIT_MIRROR_MAX_BYTES", "1073741824")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.GitMirror.Dir != "/scratch/gitmirror" || cfg.GitMirror.MaxBytes != 1<<30 {
			t.Fatalf("configured = %+v", cfg.GitMirror)
		}
	})

	t.Run("derived_from_scratch", func(t *testing.T) {
		t.Setenv("HIBOU_GIT_MIRROR_DIR", "/scratch/gitmirror")
		t.Setenv("HIBOU_WORKER_SCRATCH_BYTES", "10737418240") // 10 GiB
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		want := int64(10737418240*75) / 100
		if cfg.GitMirror.MaxBytes != want {
			t.Fatalf("derived MaxBytes = %d, want %d (75%% of scratch)", cfg.GitMirror.MaxBytes, want)
		}
		if cfg.Worker.ScratchBytes != 10737418240 {
			t.Fatalf("ScratchBytes = %d", cfg.Worker.ScratchBytes)
		}
	})

	t.Run("large_scratch_budget", func(t *testing.T) {
		t.Setenv("HIBOU_GIT_MIRROR_DIR", "/scratch/gitmirror")
		t.Setenv("HIBOU_WORKER_SCRATCH_BYTES", "9223372036854775807")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.GitMirror.MaxBytes; got != 6917529027641081855 {
			t.Fatalf("75%% of MaxInt64 = %d", got)
		}
	})

	for env, value := range map[string]string{
		"HIBOU_GIT_MIRROR_DIR":       "relative/mirror",
		"HIBOU_GIT_MIRROR_MAX_BYTES": "0",
	} {
		t.Run(env, func(t *testing.T) {
			t.Setenv("HIBOU_GIT_MIRROR_DIR", "/scratch/gitmirror")
			t.Setenv(env, value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "git_mirror") {
				t.Fatalf("err = %v, want a git_mirror rejection", err)
			}
		})
	}
}
