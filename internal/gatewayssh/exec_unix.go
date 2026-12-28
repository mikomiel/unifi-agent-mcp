//go:build !windows

package gatewayssh

import (
	"os/exec"
	"syscall"
)

func nullDevicePath() string {
	return "/dev/null"
}

func sshSubprocessEnv() []string {
	return []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
}

func configureExecCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
