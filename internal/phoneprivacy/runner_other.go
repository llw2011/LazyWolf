//go:build !windows

package phoneprivacy

import "os/exec"

func hideCommand(cmd *exec.Cmd) {}
