//go:build !linux && !darwin

package workload

import "os/exec"

func superviseLocalProcess(*exec.Cmd) {}
