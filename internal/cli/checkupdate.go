package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
)

const (
	defaultCheckUpdateURL     = "https://api.github.com/repos/mikomiel/unifi-agent-mcp/releases/latest"
	expectedReleasePrefix     = "https://github.com/mikomiel/unifi-agent-mcp/releases/"
	canonicalReleaseTagPrefix = "https://github.com/mikomiel/unifi-agent-mcp/releases/tag/"
	checkUpdateTimeout        = 10 * time.Second
	maxCheckUpdateBytes       = 1 << 20
	maxReleaseURLLen          = 512
	upgradeCommandHint        = "uv tool upgrade unifi-agent-mcp"
)

var (
	releaseTagPattern  = regexp.MustCompile(`^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)
	semverPattern      = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)
	errRedirectRefused = errors.New("redirects are refused")
)

// CheckUpdateOptions configures RunCheckUpdate for CLI execution and tests.
type CheckUpdateOptions struct {
	Args           []string
	CurrentVersion string
	EndpointURL    string
	HTTPClient     *http.Client
	Stdout         io.Writer
	Stderr         io.Writer
}

type checkUpdateResult struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	Status          string `json:"status"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
}

type semverTuple struct {
	major uint64
	minor uint64
	patch uint64
}

type githubLatestRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return errRedirectRefused
}

func defaultCheckUpdateClient() *http.Client {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg := transport.TLSClientConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		transport.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Timeout:       checkUpdateTimeout,
		Transport:     transport,
		CheckRedirect: refuseRedirect,
	}
}

func parseCheckUpdateFlags(args []string) (bool, string, bool, error) {
	fs := flag.NewFlagSet("unifi-agent-mcp check-update", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		fmt.Fprintln(&out, "Usage: unifi-agent-mcp check-update [--json]")
		fmt.Fprintln(&out, "\nManually check GitHub Releases for a newer unifi-agent-mcp version.")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "emit deterministic single-line JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, out.String(), true, nil
		}
		return false, "", false, errors.New(strings.TrimSpace(out.String()))
	}
	if fs.NArg() > 0 {
		return false, "", false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return jsonOut, "", false, nil
}

func validateCheckUpdateURL(raw string) (string, error) {
	endpoint := strings.TrimSpace(raw)
	if endpoint == "" {
		endpoint = defaultCheckUpdateURL
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("endpoint URL must use HTTPS without query, fragment, or credentials")
	}
	return endpoint, nil
}

func validateReleaseURL(raw, latestVersion string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return canonicalReleaseTagPrefix + "v" + latestVersion, nil
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", errors.New("release URL contains control characters")
		}
	}
	if !strings.HasPrefix(trimmed, expectedReleasePrefix) {
		return "", errors.New("release URL has unexpected host or prefix")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil || parsed.Fragment != "" ||
		!strings.HasPrefix(parsed.Path, "/mikomiel/unifi-agent-mcp/releases/") || strings.Contains(parsed.Path, "..") {
		return "", errors.New("release URL has unexpected host or prefix")
	}
	return trimmed, nil
}

func parseSemverString(raw string) (semverTuple, bool) {
	if !semverPattern.MatchString(raw) {
		return semverTuple{}, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return semverTuple{}, false
	}
	maj, err1 := strconv.ParseUint(parts[0], 10, 64)
	minV, err2 := strconv.ParseUint(parts[1], 10, 64)
	pat, err3 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return semverTuple{}, false
	}
	return semverTuple{major: maj, minor: minV, patch: pat}, true
}

func compareSemver(a, b semverTuple) int {
	switch {
	case a.major != b.major:
		if a.major < b.major {
			return -1
		}
		return 1
	case a.minor != b.minor:
		if a.minor < b.minor {
			return -1
		}
		return 1
	case a.patch != b.patch:
		if a.patch < b.patch {
			return -1
		}
		return 1
	default:
		return 0
	}
}

func resolveCheckStatus(currentVersion, latestVersion string) (string, bool) {
	trimmed := strings.TrimSpace(currentVersion)
	if trimmed == "" || trimmed == "dev" {
		return "dev_build", false
	}
	cur, ok := parseSemverString(strings.TrimPrefix(trimmed, "v"))
	if !ok {
		return "dev_build", false
	}
	latest, ok := parseSemverString(latestVersion)
	if !ok {
		return "up_to_date", false
	}
	if compareSemver(latest, cur) > 0 {
		return "update_available", true
	}
	return "up_to_date", false
}

// RunCheckUpdate implements the manual `unifi-agent-mcp check-update [--json]` subcommand.
// It is never invoked automatically by MCP server startup or executor loops.
// Exit codes: 0 on successful check or --help; 1 on network/HTTP/parse/oversize/write error; 2 on invalid flags/args.
func RunCheckUpdate(ctx context.Context, opts CheckUpdateOptions) int {
	stdout := opts.Stdout
	if stdout == nil {
		stdout = io.Discard
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	jsonOut, helpText, showHelp, err := parseCheckUpdateFlags(opts.Args)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "check-update: %s\n", err.Error())
		return 2
	}
	if showHelp {
		if _, werr := io.WriteString(stdout, helpText); werr != nil {
			return 1
		}
		return 0
	}

	endpoint, err := validateCheckUpdateURL(opts.EndpointURL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "check-update: %s\n", err.Error())
		return 1
	}

	current := strings.TrimSpace(opts.CurrentVersion)
	if current == "" {
		current = "dev"
	}
	current = SanitizeText(strings.TrimPrefix(current, "v"), maxVersionLen)
	if current == "" {
		current = "dev"
	}

	client := opts.HTTPClient
	if client == nil {
		client = defaultCheckUpdateClient()
	} else {
		copied := *client
		if copied.CheckRedirect == nil {
			copied.CheckRedirect = refuseRedirect
		}
		client = &copied
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "check-update: failed to build request")
		return 1
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "unifi-agent-mcp/"+current)

	resp, err := client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, errRedirectRefused):
			_, _ = fmt.Fprintln(stderr, "check-update: redirects are refused")
		case errors.Is(err, context.DeadlineExceeded):
			_, _ = fmt.Fprintln(stderr, "check-update: request timed out")
		case errors.Is(err, context.Canceled):
			_, _ = fmt.Fprintln(stderr, "check-update: request canceled")
		default:
			_, _ = fmt.Fprintln(stderr, "check-update: request failed")
		}
		return 1
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "check-update: unexpected HTTP status %d\n", resp.StatusCode)
		return 1
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCheckUpdateBytes+1))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "check-update: failed to read response body")
		return 1
	}
	if len(body) > maxCheckUpdateBytes {
		_, _ = fmt.Fprintln(stderr, "check-update: response body exceeds 1 MiB limit")
		return 1
	}

	var release githubLatestRelease
	if err := json.Unmarshal(body, &release); err != nil {
		_, _ = fmt.Fprintln(stderr, "check-update: invalid JSON response")
		return 1
	}

	tag := strings.TrimSpace(release.TagName)
	if !releaseTagPattern.MatchString(tag) {
		_, _ = fmt.Fprintln(stderr, "check-update: invalid release tag format")
		return 1
	}
	latest := strings.TrimPrefix(tag, "v")
	if _, ok := parseSemverString(latest); !ok {
		_, _ = fmt.Fprintln(stderr, "check-update: invalid release version")
		return 1
	}

	releaseURL, err := validateReleaseURL(release.HTMLURL, latest)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "check-update: %s\n", err.Error())
		return 1
	}

	status, updateAvailable := resolveCheckStatus(current, latest)
	result := checkUpdateResult{
		CurrentVersion:  SanitizeText(current, maxVersionLen),
		LatestVersion:   SanitizeText(latest, maxVersionLen),
		Status:          SanitizeText(status, maxVersionLen),
		UpdateAvailable: updateAvailable,
		ReleaseURL:      SanitizeText(releaseURL, maxReleaseURLLen),
	}

	if jsonOut {
		if err := runtime.WriteJSONLine(stdout, result); err != nil {
			return 1
		}
		return 0
	}

	var writeErr error
	switch result.Status {
	case "update_available":
		_, writeErr = fmt.Fprintf(
			stdout,
			"update available: %s -> %s\nupgrade: %s\nrelease: %s\n",
			result.CurrentVersion,
			result.LatestVersion,
			upgradeCommandHint,
			result.ReleaseURL,
		)
	case "dev_build":
		_, writeErr = fmt.Fprintf(
			stdout,
			"dev build: %s (latest release %s)\nrelease: %s\n",
			result.CurrentVersion,
			result.LatestVersion,
			result.ReleaseURL,
		)
	default:
		_, writeErr = fmt.Fprintf(
			stdout,
			"up to date: %s (latest %s)\n",
			result.CurrentVersion,
			result.LatestVersion,
		)
	}
	if writeErr != nil {
		return 1
	}
	return 0
}
