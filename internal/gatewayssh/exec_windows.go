//go:build windows

package gatewayssh

import (
	"os"
	"os/exec"
)

func nullDevicePath() string {
	return "NUL"
}

func sshSubprocessEnv() []string {
	env := make([]string, 0, 4)
	for _, key := range []string{"SYSTEMROOT", "WINDIR", "PATH"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	env = append(env, "LC_ALL=C")
	return env
}

func configureExecCmd(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}
