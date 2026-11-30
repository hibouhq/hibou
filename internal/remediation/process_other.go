//go:build !linux && !darwin

package remediation

import (
	"errors"
	"os/exec"
)

func superviseProcess(_ *exec.Cmd) error {
	return errors.New("supervised package-manager execution is not supported on this operating system")
}
