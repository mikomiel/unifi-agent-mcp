package cli_test

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func initScopeController() *fakeController {
	return &fakeController{
		getAllFn: func(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
			switch path {
			case "/v1/sites":
				return unifi.PageResult{Items: []map[string]any{
					{"id": docSite1, "name": "Home\x1b[32m"},
				}}, nil
			case "/v1/sites/" + docSite1 + "/firewall/zones":
				return unifi.PageResult{Items: []map[string]any{
					{"id": docZone1, "name": "Internal"},
					{"id": docZone2, "name": "IoT"},
					{"id": docZone3, "name": "Gateway"},
				}}, nil
			default:
				return unifi.PageResult{Items: []map[string]any{}}, nil
			}
		},
	}
}

func TestRunInitScope(t *testing.T) {
	t.Run("default fail-closed template to stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
			LoadClient: func() (cli.ControllerAPI, func(), error) {
				return initScopeController(), nil, nil
			},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		errText := stderr.String()
		if !strings.Contains(errText, "NOTE: Admit only intended data zone pairs into targets; keep Gateway/management zones outside targets.") {
			t.Fatalf("missing Gateway guidance: %q", errText)
		}
		if strings.Contains(errText, "\x1b") {
			t.Fatalf("unsanitized control char in table: %q", errText)
		}
		if !strings.Contains(errText, docSite1) || !strings.Contains(errText, docZone1) || !strings.Contains(errText, "IoT") {
			t.Fatalf("table missing discovered UUIDs/names: %q", errText)
		}
		var doc cli.ScopeTemplate
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal scope: %v (%q)", err, stdout.String())
		}
		if doc.Targets == nil || len(doc.Targets) != 0 || doc.TrafficListSites == nil || len(doc.TrafficListSites) != 0 || doc.AllowReorder {
			t.Fatalf("expected fail-closed empty template, got %+v", doc)
		}
		if _, err := policy.ParseScope(stdout.Bytes()); err == nil {
			t.Fatalf("expected empty starter template to be rejected by policy.ParseScope until operator opts in")
		}
	})

	t.Run("explicit target writes valid scope and mirrored broker policy", func(t *testing.T) {
		dir := t.TempDir()
		scopePath := filepath.Join(dir, "scope.json")
		brokerPath := filepath.Join(dir, "unifi-policy.json")
		var stdout, stderr bytes.Buffer
		code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
			Args: []string{
				"--out-scope", scopePath,
				"--out-broker-policy", brokerPath,
				"--site-id", docSite1,
				"--source-zone", docZone1,
				"--destination-zone", docZone2,
			},
			LoadClient: func() (cli.ControllerAPI, func(), error) {
				return initScopeController(), nil, nil
			},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}

		scopeRaw, err := os.ReadFile(scopePath)
		if err != nil {
			t.Fatalf("read scope: %v", err)
		}
		parsed, err := policy.ParseScope(scopeRaw)
		if err != nil {
			t.Fatalf("ParseScope rejected generated scope: %v (%q)", err, string(scopeRaw))
		}
		if len(parsed.Targets) != 1 || parsed.Targets[0].SiteID != docSite1 || parsed.Targets[0].SourceZone != docZone1 || parsed.Targets[0].DestinationZone != docZone2 {
			t.Fatalf("unexpected parsed scope: %+v", parsed)
		}

		brokerRaw, err := os.ReadFile(brokerPath)
		if err != nil {
			t.Fatalf("read broker policy: %v", err)
		}
		var bdoc cli.BrokerPolicyTemplate
		if err := json.Unmarshal(brokerRaw, &bdoc); err != nil {
			t.Fatalf("unmarshal broker policy: %v", err)
		}
		if bdoc.Executor != "CN=unifi-executor.example.test" || bdoc.AllowReorder {
			t.Fatalf("unexpected broker policy header: %+v", bdoc)
		}
		if got := bdoc.Requesters["CN=unifi-mcp.example.test"]; len(got) != 1 || got[0] != "198.51.100.10" {
			t.Fatalf("unexpected requesters: %+v", bdoc.Requesters)
		}
		if len(bdoc.Targets) != 1 || bdoc.Targets[0] != parsed.Targets[0] {
			t.Fatalf("broker targets %+v do not mirror scope targets %+v", bdoc.Targets, parsed.Targets)
		}
		if bdoc.Labels.Zones[docZone2] != "IoT" || bdoc.Labels.Sites[docSite1] == "" {
			t.Fatalf("missing populated labels: %+v", bdoc.Labels)
		}
	})

	t.Run("out-broker-policy without out-scope keeps stdout pure json", func(t *testing.T) {
		brokerPath := filepath.Join(t.TempDir(), "unifi-policy.json")
		var stdout, stderr bytes.Buffer
		code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
			Args: []string{
				"--out-broker-policy", brokerPath,
				"--site-id", docSite1,
				"--source-zone", docZone1,
				"--destination-zone", docZone2,
			},
			LoadClient: func() (cli.ControllerAPI, func(), error) {
				return initScopeController(), nil, nil
			},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "wrote broker policy template to ") {
			t.Fatalf("stderr missing broker policy status line: %q", stderr.String())
		}
		var doc cli.ScopeTemplate
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout was not pure JSON: %v (%q)", err, stdout.String())
		}
		if len(doc.Targets) != 1 || doc.Targets[0].SiteID != docSite1 {
			t.Fatalf("unexpected scope targets: %+v", doc.Targets)
		}
		brokerRaw, err := os.ReadFile(brokerPath)
		if err != nil {
			t.Fatalf("read broker policy: %v", err)
		}
		var bdoc cli.BrokerPolicyTemplate
		if err := json.Unmarshal(brokerRaw, &bdoc); err != nil {
			t.Fatalf("unmarshal broker policy: %v", err)
		}
		if strings.Contains(bdoc.Labels.Sites[docSite1], "\x1b") || len(bdoc.Labels.Sites[docSite1]) > 128 {
			t.Fatalf("unsanitized or overlong site label: %q", bdoc.Labels.Sites[docSite1])
		}
	})

	t.Run("partial or invalid target flags exit 2", func(t *testing.T) {
		for _, args := range [][]string{
			{"--site-id", docSite1},
			{"--site-id", docSite1, "--source-zone", docZone1},
			{"--site-id", "not-uuid", "--source-zone", docZone1, "--destination-zone", docZone2},
			{"extra"},
		} {
			var stdout, stderr bytes.Buffer
			code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
				Args:       args,
				LoadClient: func() (cli.ControllerAPI, func(), error) { return initScopeController(), nil, nil },
				Stdout:     &stdout,
				Stderr:     &stderr,
			})
			if code != 2 {
				t.Fatalf("args=%v code=%d, want 2 stderr=%q", args, code, stderr.String())
			}
		}
	})

	t.Run("unknown target uuid exits 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
			Args: []string{
				"--site-id", docSite1,
				"--source-zone", docZone1,
				"--destination-zone", "00000000-0000-4000-8000-000000000099",
			},
			LoadClient: func() (cli.ControllerAPI, func(), error) { return initScopeController(), nil, nil },
			Stdout:     &stdout,
			Stderr:     &stderr,
		})
		if code != 1 || !strings.Contains(stderr.String(), "not found on site") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("config error exits 2 without leaking marker", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{
			LoadClient: func() (cli.ControllerAPI, func(), error) {
				return nil, nil, runtime.NewConfigError(unifi.CodeAPINotConfigured, "UNIFI_NETWORK_API_KEY", "not set")
			},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != 2 || !strings.Contains(stderr.String(), "UNIFI_NETWORK_API_KEY") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("help exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := cli.RunInitScope(t.Context(), cli.InitScopeOptions{Args: []string{"--help"}, Stdout: &stdout, Stderr: &stderr}); code != 0 || !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
}
