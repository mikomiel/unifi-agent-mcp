package runtime_test

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	stdruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
)

func mapEnv(values map[string]string) runtime.Env {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestReadSecretAndMarkerNonLeak(t *testing.T) {
	dir := t.TempDir()
	validFile := filepath.Join(dir, "valid.key")
	if err := os.WriteFile(validFile, []byte("  synthetic-secret-value \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(emptyFile, []byte(" \n\t "), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidUTF8File := filepath.Join(dir, "bad.key")
	markerUTF8 := "MARKER_SECRET_INVALID_UTF8"
	if err := os.WriteFile(invalidUTF8File, append([]byte{0xff, 0xfe}, []byte(markerUTF8)...), 0o600); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(dir, "does-not-exist.key")

	tests := []struct {
		name     string
		env      map[string]string
		varName  string
		code     string
		required bool
		wantVal  string
		wantErr  string
		markers  []string
	}{
		{
			name:     "direct value trimmed",
			env:      map[string]string{"UNIFI_NETWORK_API_KEY": "  direct-key  "},
			varName:  "UNIFI_NETWORK_API_KEY",
			code:     "UNIFI_MCP_CONFIG",
			required: true,
			wantVal:  "direct-key",
		},
		{
			name:     "file value trimmed",
			env:      map[string]string{"UNIFI_NETWORK_WRITE_KEY_FILE": validFile},
			varName:  "UNIFI_NETWORK_WRITE_KEY",
			code:     "UNIFI_EXECUTOR_CONFIG",
			required: true,
			wantVal:  "synthetic-secret-value",
		},
		{
			name:     "optional unset returns empty",
			env:      map[string]string{},
			varName:  "UNIFI_MCP_READ_TOKEN",
			code:     "UNIFI_MCP_CONFIG",
			required: false,
			wantVal:  "",
		},
		{
			name:     "required unset names setting",
			env:      map[string]string{},
			varName:  "UNIFI_NETWORK_API_KEY",
			code:     "UNIFI_MCP_CONFIG",
			required: true,
			wantErr:  "UNIFI_MCP_CONFIG: UNIFI_NETWORK_API_KEY: not set",
		},
		{
			name: "both direct and file refused without leaking markers",
			env: map[string]string{
				"UNIFI_NETWORK_API_KEY":      "MARKER_SECRET_API_KEY",
				"UNIFI_NETWORK_API_KEY_FILE": validFile,
			},
			varName:  "UNIFI_NETWORK_API_KEY",
			code:     "UNIFI_MCP_CONFIG",
			required: true,
			wantErr:  "UNIFI_MCP_CONFIG: UNIFI_NETWORK_API_KEY: cannot be set together with UNIFI_NETWORK_API_KEY_FILE",
			markers:  []string{"MARKER_SECRET_API_KEY", "synthetic-secret-value"},
		},
		{
			name:     "unreadable file names _FILE setting",
			env:      map[string]string{"UNIFI_NETWORK_WRITE_KEY_FILE": missingFile},
			varName:  "UNIFI_NETWORK_WRITE_KEY",
			code:     "UNIFI_EXECUTOR_CONFIG",
			required: true,
			wantErr:  "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY_FILE: file is unreadable",
			markers:  []string{missingFile},
		},
		{
			name:     "empty file names _FILE setting",
			env:      map[string]string{"UNIFI_MCP_REQUEST_TOKEN_FILE": emptyFile},
			varName:  "UNIFI_MCP_REQUEST_TOKEN",
			code:     "UNIFI_MCP_CONFIG",
			required: true,
			wantErr:  "UNIFI_MCP_CONFIG: UNIFI_MCP_REQUEST_TOKEN_FILE: file is empty",
		},
		{
			name:     "invalid UTF-8 file never echoes bytes",
			env:      map[string]string{"UNIFI_MCP_READ_TOKEN_FILE": invalidUTF8File},
			varName:  "UNIFI_MCP_READ_TOKEN",
			code:     "UNIFI_MCP_CONFIG",
			required: true,
			wantErr:  "UNIFI_MCP_CONFIG: UNIFI_MCP_READ_TOKEN_FILE: file is not valid UTF-8",
			markers:  []string{markerUTF8},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runtime.ReadSecret(mapEnv(tc.env), tc.varName, tc.code, tc.required)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("got nil error, want %q", tc.wantErr)
				}
				if err.Error() != tc.wantErr {
					t.Fatalf("err = %q, want %q", err.Error(), tc.wantErr)
				}
				for _, m := range tc.markers {
					if strings.Contains(err.Error(), m) {
						t.Fatalf("err %q leaked marker %q", err.Error(), m)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantVal {
				t.Fatalf("got %q, want %q", got, tc.wantVal)
			}
		})
	}
}

func TestReadNonEmptyAndParsers(t *testing.T) {
	if _, err := runtime.ReadNonEmpty(mapEnv(nil), "UNIFI_BROKER_EXECUTOR_IDENTITY", "UNIFI_EXECUTOR_CONFIG"); err == nil ||
		err.Error() != "UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_EXECUTOR_IDENTITY: not set" {
		t.Fatalf("unexpected ReadNonEmpty error: %v", err)
	}
	if v, err := runtime.ReadNonEmpty(mapEnv(map[string]string{"ID": " exec-1 "}), "ID", "CODE"); err != nil || v != "exec-1" {
		t.Fatalf("got (%q, %v), want (exec-1, nil)", v, err)
	}

	boolTests := []struct {
		raw     string
		want    bool
		wantErr string
	}{
		{"", true, ""},
		{"1", true, ""},
		{"TRUE", true, ""},
		{" Yes ", true, ""},
		{"0", false, ""},
		{"False", false, ""},
		{"no", false, ""},
		{"maybe", false, "UNIFI_MCP_CONFIG: UNIFI_FLAG: must be a boolean value"},
	}
	for _, tc := range boolTests {
		t.Run("bool/"+tc.raw, func(t *testing.T) {
			got, err := runtime.ParseBool(mapEnv(map[string]string{"UNIFI_FLAG": tc.raw}), "UNIFI_FLAG", "UNIFI_MCP_CONFIG", true)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%v, %v), want (%v, nil)", got, err, tc.want)
			}
		})
	}

	intTests := []struct {
		name    string
		env     map[string]string
		unit    string
		want    int
		wantSet bool
		wantErr string
	}{
		{name: "unset", env: map[string]string{}, wantSet: false},
		{name: "min", env: map[string]string{"UNIFI_MCP_PORT": "1"}, want: 1, wantSet: true},
		{name: "max", env: map[string]string{"UNIFI_MCP_PORT": "65535"}, want: 65535, wantSet: true},
		{name: "blank set fails", env: map[string]string{"UNIFI_MCP_PORT": "   "}, wantErr: "UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535"},
		{name: "negative fails", env: map[string]string{"UNIFI_MCP_PORT": "-1"}, wantErr: "UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535"},
		{name: "plus sign fails", env: map[string]string{"UNIFI_MCP_PORT": "+80"}, wantErr: "UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535"},
		{name: "unicode digit fails", env: map[string]string{"UNIFI_MCP_PORT": "٨٠"}, wantErr: "UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535"},
		{name: "out of range with unit", env: map[string]string{"UNIFI_MCP_PORT": "70000"}, unit: "seconds", wantErr: "UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535 seconds"},
	}
	for _, tc := range intTests {
		t.Run("int/"+tc.name, func(t *testing.T) {
			got, set, err := runtime.ParseOptionalInt(mapEnv(tc.env), "UNIFI_MCP_PORT", "UNIFI_MCP_CONFIG", 1, 65535, tc.unit)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want || set != tc.wantSet {
				t.Fatalf("got (%d, %v, %v), want (%d, %v, nil)", got, set, err, tc.want, tc.wantSet)
			}
		})
	}
}

func TestSDNotifyAndNotifier(t *testing.T) {
	if runtime.SDNotify("", "READY=1") {
		t.Fatal("empty socket path must return false")
	}
	if runtime.SDNotify("relative.sock", "READY=1") {
		t.Fatal("relative socket path must return false")
	}
	if stdruntime.GOOS == "windows" {
		t.Skip("unixgram sockets are unavailable on Windows")
	}

	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	messages := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 128)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			messages <- string(buf[:n])
		}
	}()

	env := mapEnv(map[string]string{
		"NOTIFY_SOCKET": sockPath,
		"WATCHDOG_PID":  "4242",
		"WATCHDOG_USEC": "200000",
	})
	if _, ok := runtime.WatchdogInterval(env, 9999); ok {
		t.Fatal("mismatched WATCHDOG_PID must disable watchdog")
	}
	interval, ok := runtime.WatchdogInterval(env, 4242)
	if !ok || interval != runtime.MinWatchdogInterval {
		t.Fatalf("WatchdogInterval = (%v, %v), want (%v, true)", interval, ok, runtime.MinWatchdogInterval)
	}

	notifier := runtime.NewNotifier(env, 4242)
	if !notifier.Ready() {
		t.Fatal("expected Ready to send READY=1")
	}
	if notifier.Ready() {
		t.Fatal("second Ready call must be a no-op")
	}
	if !notifier.IsReady() {
		t.Fatal("expected IsReady true")
	}

	deadline := time.After(2 * time.Second)
	sawReady, sawWatchdog, sawStopping := false, false, false
	for !sawReady || !sawWatchdog {
		select {
		case msg := <-messages:
			switch msg {
			case "READY=1":
				sawReady = true
			case "WATCHDOG=1":
				sawWatchdog = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for READY/WATCHDOG (ready=%v watchdog=%v)", sawReady, sawWatchdog)
		}
	}
	if !notifier.Stopping() {
		t.Fatal("expected Stopping to send STOPPING=1")
	}
	if notifier.Stopping() {
		t.Fatal("second Stopping call must be a no-op")
	}
	for !sawStopping {
		select {
		case msg := <-messages:
			if msg == "STOPPING=1" {
				sawStopping = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for STOPPING=1")
		}
	}
	_ = conn.Close()
	<-done
}

func TestVersionAndWriteJSONLine(t *testing.T) {
	if got := runtime.Version(" v1.2.3 "); got != "1.2.3" {
		t.Fatalf("Version = %q, want 1.2.3", got)
	}
	var buf bytes.Buffer
	if err := runtime.WriteJSONLine(&buf, map[string]string{"z": "last", "a": "first"}); err != nil {
		t.Fatal(err)
	}
	want := `{"a":"first","z":"last"}` + "\n"
	if buf.String() != want {
		t.Fatalf("WriteJSONLine = %q, want %q", buf.String(), want)
	}
}
