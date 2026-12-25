package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "version",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "unifi-firewall-executor ",
		},
		{
			name:       "help long",
			args:       []string{"--help"},
			wantCode:   0,
			wantStdout: "Usage: unifi-firewall-executor",
		},
		{
			name:       "help short",
			args:       []string{"-h"},
			wantCode:   0,
			wantStdout: "Usage: unifi-firewall-executor",
		},
		{
			name:       "unknown flag",
			args:       []string{"--unknown"},
			wantCode:   2,
			wantStderr: "flag provided but not defined",
		},
		{
			name:       "unexpected argument",
			args:       []string{"extra"},
			wantCode:   2,
			wantStderr: "UNIFI_EXECUTOR_CONFIG: unexpected argument",
		},
		{
			name:       "default stub",
			args:       nil,
			wantCode:   2,
			wantStderr: "UNIFI_EXECUTOR_CONFIG: Go executor runtime is not yet implemented",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tc.args, &stdout, &stderr)
			if got != tc.wantCode {
				t.Fatalf("run(%v) code = %d, want %d (stdout=%q stderr=%q)", tc.args, got, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout == "" && stdout.Len() != 0 {
				t.Fatalf("run(%v) stdout = %q, want empty", tc.args, stdout.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("run(%v) stdout = %q, want substring %q", tc.args, stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr == "" && stderr.Len() != 0 {
				t.Fatalf("run(%v) stderr = %q, want empty", tc.args, stderr.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("run(%v) stderr = %q, want substring %q", tc.args, stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestVersionOverride(t *testing.T) {
	prev := version
	t.Cleanup(func() { version = prev })
	for _, raw := range []string{"1.2.3", "v1.2.3"} {
		version = raw
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
			t.Fatalf("run(--version) with %q code = %d, stderr=%q", raw, code, stderr.String())
		}
		want := "unifi-firewall-executor 1.2.3\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	}
}
