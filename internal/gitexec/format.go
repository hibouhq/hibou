package gitexec

import (
	"context"
	"fmt"
	"strings"
)

// ObjectFormat returns the local repository's Git object format ("sha1" or
// "sha256") using `git rev-parse --show-object-format`.
func ObjectFormat(ctx context.Context, cfg Config) (string, error) {
	out, err := Run(ctx, cfg, nil, "rev-parse", "--show-object-format")
	if err != nil {
		return "", err
	}
	format := strings.TrimSpace(string(out))
	if format != "sha1" && format != "sha256" {
		return "", fmt.Errorf("unsupported git object format %q", format)
	}
	return format, nil
}
