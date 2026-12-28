// Package cli implements operator onboarding subcommands shared by unifi-agent-mcp
// and unifi-firewall-executor (doctor, pin-cert, and init-scope).
package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	json "encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	// StatusOK indicates a passing check.
	StatusOK = "ok"
	// StatusWarn indicates a non-fatal warning (exit code stays 0).
	StatusWarn = "warn"
	// StatusFail indicates a failed check.
	StatusFail = "fail"
	// StatusNotChecked indicates a check skipped because a prerequisite failed.
	StatusNotChecked = "not_checked"

	certExpiryWarnWindow = 30 * 24 * time.Hour
	integrationSuffix    = "/proxy/network/integration"
	maxSanitizedLen      = 256
	maxVersionLen        = 64
)

var v11ProbeEndpoints = []string{
	"wans",
	"wifi/broadcasts",
	"dns/policies",
	"acl-rules",
	"traffic-matching-lists",
}

// ControllerAPI is the narrow read interface used by doctor and init-scope.
// *unifi.Client satisfies this interface.
type ControllerAPI interface {
	Get(ctx context.Context, path string, query url.Values) (map[string]any, error)
	GetAll(ctx context.Context, path string, extraQuery url.Values) (unifi.PageResult, error)
}

// ServerBrokerAPI is the narrow broker read interface used by server doctor.
// *broker.Client satisfies this interface.
type ServerBrokerAPI interface {
	ListRequests(ctx context.Context, status string, limit int) ([]broker.RequestSummary, error)
}

// ExecutorBrokerAPI is the narrow broker queue interface used by executor doctor.
// *broker.Client satisfies this interface.
type ExecutorBrokerAPI interface {
	Work(ctx context.Context) (ready, recover []string, err error)
}

// Check records one preflight check result without secret values or raw upstream bodies.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// Report aggregates ordered doctor checks and an overall pass flag (true when no check fails).
type Report struct {
	OK     bool    `json:"ok"`
	Checks []Check `json:"checks"`
}

// ServerDoctorTarget holds the validated dependencies inspected by unifi-agent-mcp doctor.
type ServerDoctorTarget struct {
	BaseURL          string
	CertPEM          string
	ReadAPI          ControllerAPI
	WriteAPI         ControllerAPI
	ReadUsesWriteKey bool
	Scope            *policy.PolicyScope
	Broker           ServerBrokerAPI
}

// ServerDoctorOptions configures RunServerDoctor.
type ServerDoctorOptions struct {
	LoadConfig   func() (ServerDoctorTarget, func(), error)
	HasScopeEnv  bool
	HasBrokerEnv bool
	Now          func() time.Time
	JSON         bool
	Stdout       io.Writer
	Stderr       io.Writer
}

// ExecutorDoctorTarget holds the validated dependencies inspected by unifi-firewall-executor doctor.
type ExecutorDoctorTarget struct {
	BaseURL   string
	CertPEM   string
	PublicKey ed25519.PublicKey
	API       ControllerAPI
	Scope     *policy.PolicyScope
	Broker    ExecutorBrokerAPI
}

// ExecutorDoctorOptions configures RunExecutorDoctor.
type ExecutorDoctorOptions struct {
	LoadConfig func() (ExecutorDoctorTarget, func(), error)
	Now        func() time.Time
	JSON       bool
	Stdout     io.Writer
	Stderr     io.Writer
}

// DoctorFlags holds parsed CLI flags for the doctor subcommand.
type DoctorFlags struct {
	JSON                 bool
	UnsafeDirectWrites   bool
	UnsafeDirectUnscoped bool
}

// ParseDoctorFlags parses flags for the doctor subcommand.
// When allowDirect is false (executor), Mode 3 flags are not registered.
func ParseDoctorFlags(name string, args []string, allowDirect bool) (DoctorFlags, string, bool, error) {
	fs := flag.NewFlagSet(name+" doctor", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		if allowDirect {
			fmt.Fprintf(&out, "Usage: %s doctor [--json] [--unsafe-direct-writes] [--unsafe-direct-unscoped]\n\n", name)
		} else {
			fmt.Fprintf(&out, "Usage: %s doctor [--json]\n\n", name)
		}
		fmt.Fprintln(&out, "Run single-screen preflight checks against configuration, TLS pins, controller, scope, and broker.")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var parsed DoctorFlags
	fs.BoolVar(&parsed.JSON, "json", false, "emit deterministic JSON report")
	if allowDirect {
		fs.BoolVar(&parsed.UnsafeDirectWrites, "unsafe-direct-writes", false, "validate Mode 3 scoped/unscoped direct-write configuration")
		fs.BoolVar(&parsed.UnsafeDirectUnscoped, "unsafe-direct-unscoped", false, "combine with --unsafe-direct-writes for unscoped Mode 3")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return DoctorFlags{}, out.String(), true, nil
		}
		return DoctorFlags{}, "", false, errors.New(strings.TrimSpace(out.String()))
	}
	if fs.NArg() > 0 {
		return DoctorFlags{}, "", false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return parsed, "", false, nil
}

// RunServerDoctor executes all preflight checks for unifi-agent-mcp and writes the report.
// Exit codes: 0 (no failures; warnings allowed), 1 (runtime or output write failure), 2 (config failure).
func RunServerDoctor(ctx context.Context, opts ServerDoctorOptions) int {
	nowFn := resolveNow(opts.Now)
	var checks []Check
	cfgFailed := false

	target, cleanup, err := opts.LoadConfig()
	if err != nil {
		cfgFailed = true
		checks = append(checks, Check{
			Name:   "config",
			Status: StatusFail,
			Detail: safeConfigDetail(err),
			Fix:    configFixHint(err),
		})
		checks = append(checks,
			notChecked("tls_pin", "config"),
			notChecked("controller_info", "config"),
			notChecked("controller_sites", "config"),
			notChecked("v11_endpoints", "config"),
		)
		if opts.HasScopeEnv {
			checks = append(checks, notChecked("scope_uuids", "config"))
		}
		if opts.HasBrokerEnv {
			checks = append(checks, notChecked("broker_mtls", "config"))
		}
	} else {
		if cleanup != nil {
			defer cleanup()
		}
		checks = append(checks, Check{
			Name:   "config",
			Status: StatusOK,
			Detail: "environment configuration valid",
		})
		pinCheck := checkPinFile(target.CertPEM, nowFn())
		checks = append(checks, pinCheck)

		if pinCheck.Status == StatusFail {
			checks = append(checks,
				notChecked("controller_info", "tls_pin"),
				notChecked("controller_sites", "tls_pin"),
				notChecked("v11_endpoints", "tls_pin"),
			)
			if target.Scope != nil {
				checks = append(checks, notChecked("scope_uuids", "tls_pin"))
			}
			if target.WriteAPI != nil {
				checks = append(checks, notChecked("controller_write_auth", "tls_pin"))
			}
		} else {
			infoCheck, ctrlVersion := checkControllerInfo(ctx, target.ReadAPI, target.BaseURL, target.ReadUsesWriteKey)
			checks = append(checks, infoCheck)
			if infoCheck.Status == StatusFail {
				checks = append(checks,
					notChecked("controller_sites", "controller_info"),
					notChecked("v11_endpoints", "controller_info"),
				)
				if target.Scope != nil {
					checks = append(checks, notChecked("scope_uuids", "controller_info"))
				}
			} else {
				sitesCheck, sitesPage := checkControllerSites(ctx, target.ReadAPI, target.BaseURL, ctrlVersion, target.ReadUsesWriteKey)
				checks = append(checks, sitesCheck)
				if sitesCheck.Status == StatusFail {
					checks = append(checks, notChecked("v11_endpoints", "controller_sites"))
					if target.Scope != nil {
						checks = append(checks, notChecked("scope_uuids", "controller_sites"))
					}
				} else {
					firstSiteID := ""
					if id, ok := sitesPage.Items[0]["id"].(string); ok {
						firstSiteID = id
					}
					checks = append(checks, checkV11Endpoints(ctx, target.ReadAPI, firstSiteID))
					if target.Scope != nil {
						checks = append(checks, checkScopeUUIDs(ctx, target.ReadAPI, target.Scope, sitesPage))
					}
				}
			}
			if target.WriteAPI != nil {
				checks = append(checks, checkControllerWriteAuth(ctx, target.WriteAPI, target.BaseURL))
			}
		}

		if target.Broker != nil {
			checks = append(checks, checkServerBroker(ctx, target.Broker))
		}
	}

	report := buildReport(checks)
	if err := WriteReport(opts.Stdout, report, opts.JSON); err != nil {
		if opts.Stderr != nil {
			_, _ = fmt.Fprintln(opts.Stderr, "doctor: failed to write output")
		}
		return 1
	}
	if cfgFailed {
		return 2
	}
	if !report.OK {
		return 1
	}
	return 0
}

// RunExecutorDoctor executes all preflight checks for unifi-firewall-executor and writes the report.
// Exit codes: 0 (no failures; warnings allowed), 1 (runtime or output write failure), 2 (config failure).
func RunExecutorDoctor(ctx context.Context, opts ExecutorDoctorOptions) int {
	nowFn := resolveNow(opts.Now)
	var checks []Check
	cfgFailed := false

	target, cleanup, err := opts.LoadConfig()
	if err != nil {
		cfgFailed = true
		checks = append(checks, Check{
			Name:   "config",
			Status: StatusFail,
			Detail: safeConfigDetail(err),
			Fix:    configFixHint(err),
		})
		checks = append(checks,
			notChecked("signing_key", "config"),
			notChecked("tls_pin", "config"),
			notChecked("controller_info", "config"),
			notChecked("scope_uuids", "config"),
			notChecked("broker_mtls", "config"),
		)
	} else {
		if cleanup != nil {
			defer cleanup()
		}
		checks = append(checks, Check{
			Name:   "config",
			Status: StatusOK,
			Detail: "environment configuration valid",
		})
		checks = append(checks, checkSigningKey(target.PublicKey))
		pinCheck := checkPinFile(target.CertPEM, nowFn())
		checks = append(checks, pinCheck)

		if pinCheck.Status == StatusFail {
			checks = append(checks,
				notChecked("controller_info", "tls_pin"),
				notChecked("scope_uuids", "tls_pin"),
			)
		} else {
			infoCheck, _ := checkControllerInfo(ctx, target.API, target.BaseURL, true)
			checks = append(checks, infoCheck)
			if infoCheck.Status == StatusFail {
				checks = append(checks, notChecked("scope_uuids", "controller_info"))
			} else {
				sitesPage, serr := target.API.GetAll(ctx, "/v1/sites", nil)
				if serr != nil {
					checks = append(checks, Check{
						Name:   "scope_uuids",
						Status: StatusFail,
						Detail: safeAPIError(serr, "failed to list controller sites"),
						Fix:    controllerFixHint(serr, target.BaseURL, true),
					})
				} else if target.Scope == nil {
					checks = append(checks, Check{
						Name:   "scope_uuids",
						Status: StatusFail,
						Detail: "firewall scope is not loaded",
						Fix:    "set UNIFI_FIREWALL_SCOPE_FILE to a valid scope.json",
					})
				} else {
					checks = append(checks, checkScopeUUIDs(ctx, target.API, target.Scope, sitesPage))
				}
			}
		}

		checks = append(checks, checkExecutorBroker(ctx, target.Broker))
	}

	report := buildReport(checks)
	if err := WriteReport(opts.Stdout, report, opts.JSON); err != nil {
		if opts.Stderr != nil {
			_, _ = fmt.Fprintln(opts.Stderr, "doctor: failed to write output")
		}
		return 1
	}
	if cfgFailed {
		return 2
	}
	if !report.OK {
		return 1
	}
	return 0
}

// WriteReport renders report either as deterministic JSON or single-line human output.
func WriteReport(w io.Writer, report Report, asJSON bool) error {
	if asJSON {
		encoded, err := json.Marshal(report, json.Deterministic(true))
		if err != nil {
			return fmt.Errorf("marshal doctor report: %w", err)
		}
		line := make([]byte, 0, len(encoded)+1)
		line = append(line, encoded...)
		line = append(line, '\n')
		_, err = w.Write(line)
		return err
	}
	for _, c := range report.Checks {
		var line string
		switch c.Status {
		case StatusOK:
			line = fmt.Sprintf("ok: %s: %s\n", c.Name, c.Detail)
		case StatusWarn:
			line = fmt.Sprintf("warn: %s: %s\n", c.Name, c.Detail)
		case StatusFail:
			if c.Fix != "" {
				line = fmt.Sprintf("FAIL: %s: %s — fix: %s\n", c.Name, c.Detail, c.Fix)
			} else {
				line = fmt.Sprintf("FAIL: %s: %s\n", c.Name, c.Detail)
			}
		default:
			line = fmt.Sprintf("not checked: %s: %s\n", c.Name, c.Detail)
		}
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

// ParseSingleLeafCertPEM decodes exactly one PEM CERTIFICATE block with no trailing content.
func ParseSingleLeafCertPEM(rawPEM string) (*x509.Certificate, error) {
	if strings.TrimSpace(rawPEM) == "" {
		return nil, errors.New("certificate pin is empty")
	}
	block, rest := pem.Decode([]byte(rawPEM))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("expected exactly one CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("certificate pin is invalid X.509")
	}
	return cert, nil
}

// ValidatePinnedCert validates an optional pinned leaf certificate PEM against now,
// returning an error if the PEM is malformed, not yet valid, or expired.
func ValidatePinnedCert(certPEM string, now time.Time) error {
	chk := checkPinFile(certPEM, now)
	if chk.Status == StatusFail {
		return errors.New(chk.Detail)
	}
	return nil
}

func checkPinFile(certPEM string, now time.Time) Check {
	if strings.TrimSpace(certPEM) == "" {
		return Check{
			Name:   "tls_pin",
			Status: StatusOK,
			Detail: "system trust store",
		}
	}
	cert, err := ParseSingleLeafCertPEM(certPEM)
	if err != nil {
		return Check{
			Name:   "tls_pin",
			Status: StatusFail,
			Detail: err.Error(),
			Fix:    "re-pin the controller leaf certificate with unifi-agent-mcp pin-cert --url <controller-https-url> --out <cert-path>",
		}
	}
	notAfterDate := cert.NotAfter.UTC().Format("2006-01-02")
	if now.Before(cert.NotBefore) {
		return Check{
			Name:   "tls_pin",
			Status: StatusFail,
			Detail: fmt.Sprintf("pinned leaf certificate is not valid before %s", cert.NotBefore.UTC().Format("2006-01-02")),
			Fix:    "verify the host clock or re-pin the active controller certificate with unifi-agent-mcp pin-cert",
		}
	}
	remaining := cert.NotAfter.Sub(now)
	if remaining <= 0 {
		return Check{
			Name:   "tls_pin",
			Status: StatusFail,
			Detail: fmt.Sprintf("pinned leaf certificate expired on %s", notAfterDate),
			Fix:    "re-pin the active controller leaf certificate with unifi-agent-mcp pin-cert --url <controller-https-url> --out <cert-path>",
		}
	}
	days := int(remaining / (24 * time.Hour))
	if remaining < certExpiryWarnWindow {
		expiryText := fmt.Sprintf("in %d day(s)", days)
		if days == 0 {
			expiryText = "in less than 1 day"
		}
		return Check{
			Name:   "tls_pin",
			Status: StatusWarn,
			Detail: fmt.Sprintf("pinned leaf certificate expires %s (%s); renew and re-pin", expiryText, notAfterDate),
		}
	}
	return Check{
		Name:   "tls_pin",
		Status: StatusOK,
		Detail: fmt.Sprintf("pinned leaf certificate valid until %s (%d days remaining)", notAfterDate, days),
	}
}

func checkSigningKey(pub ed25519.PublicKey) Check {
	if len(pub) != ed25519.PublicKeySize {
		return Check{
			Name:   "signing_key",
			Status: StatusFail,
			Detail: "missing or invalid ssh-ed25519 public key",
			Fix:    "point UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE to a single-line OpenSSH ssh-ed25519 public key",
		}
	}
	sum := sha256.Sum256(pub)
	return Check{
		Name:   "signing_key",
		Status: StatusOK,
		Detail: "valid ssh-ed25519 public key (SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + ")",
	}
}

func checkControllerInfo(ctx context.Context, api ControllerAPI, baseURL string, writeKey bool) (Check, string) {
	if api == nil {
		return Check{
			Name:   "controller_info",
			Status: StatusFail,
			Detail: "controller client is not configured",
			Fix:    "check UNIFI_NETWORK_URL and API key settings",
		}, ""
	}
	info, err := api.Get(ctx, "/v1/info", nil)
	if err != nil {
		return Check{
			Name:   "controller_info",
			Status: StatusFail,
			Detail: safeAPIError(err, "controller /v1/info request failed"),
			Fix:    controllerFixHint(err, baseURL, writeKey),
		}, ""
	}
	ctrlVer := ""
	if rawVer, ok := info["applicationVersion"].(string); ok && strings.TrimSpace(rawVer) != "" {
		ctrlVer = SanitizeText(strings.TrimSpace(rawVer), maxVersionLen)
	}
	detail := "controller /v1/info reachable"
	if ctrlVer != "" {
		detail = fmt.Sprintf("controller version %s", ctrlVer)
	}
	return Check{
		Name:   "controller_info",
		Status: StatusOK,
		Detail: detail,
	}, ctrlVer
}

func checkControllerWriteAuth(ctx context.Context, api ControllerAPI, baseURL string) Check {
	if _, err := api.Get(ctx, "/v1/info", nil); err != nil {
		return Check{
			Name:   "controller_write_auth",
			Status: StatusFail,
			Detail: safeAPIError(err, "controller write-key /v1/info request failed"),
			Fix:    controllerFixHint(err, baseURL, true),
		}
	}
	return Check{
		Name:   "controller_write_auth",
		Status: StatusOK,
		Detail: "write API key authenticated against /v1/info",
	}
}

func checkControllerSites(ctx context.Context, api ControllerAPI, baseURL, ctrlVersion string, writeKey bool) (Check, unifi.PageResult) {
	sitesPage, err := api.GetAll(ctx, "/v1/sites", nil)
	if err != nil {
		return Check{
			Name:   "controller_sites",
			Status: StatusFail,
			Detail: safeAPIError(err, "controller /v1/sites request failed"),
			Fix:    controllerFixHint(err, baseURL, writeKey),
		}, unifi.PageResult{}
	}
	if len(sitesPage.Items) == 0 {
		fix := "verify the Viewer API key has access to at least one UniFi site"
		if writeKey {
			fix = "verify UNIFI_NETWORK_WRITE_KEY has access to at least one UniFi site"
		}
		return Check{
			Name:   "controller_sites",
			Status: StatusFail,
			Detail: "controller returned 0 sites",
			Fix:    fix,
		}, sitesPage
	}
	detail := fmt.Sprintf("%d site(s) visible", len(sitesPage.Items))
	if ctrlVersion != "" {
		detail += ", controller " + ctrlVersion
	}
	if sitesPage.Truncated {
		detail += " (truncated)"
	}
	return Check{
		Name:   "controller_sites",
		Status: StatusOK,
		Detail: detail,
	}, sitesPage
}

func checkV11Endpoints(ctx context.Context, api ControllerAPI, siteID string) Check {
	if strings.TrimSpace(siteID) == "" {
		return Check{
			Name:   "v11_endpoints",
			Status: StatusWarn,
			Detail: "first site has no id; skipped endpoint probe",
		}
	}
	q := url.Values{"limit": {"1"}, "offset": {"0"}}
	supported := 0
	var degraded []string
	var hardErrors []string
	for _, endpoint := range v11ProbeEndpoints {
		path := "/v1/sites/" + url.PathEscape(siteID) + "/" + endpoint
		_, err := api.Get(ctx, path, q)
		if err == nil {
			supported++
			continue
		}
		if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
			degraded = append(degraded, endpoint)
			continue
		}
		hardErrors = append(hardErrors, fmt.Sprintf("%s (%s)", endpoint, safeErrorCode(err)))
	}
	total := len(v11ProbeEndpoints)
	if len(hardErrors) > 0 {
		return Check{
			Name:   "v11_endpoints",
			Status: StatusFail,
			Detail: fmt.Sprintf("%d/%d supported; failed: %s", supported, total, strings.Join(hardErrors, ", ")),
			Fix:    "check controller health, API key permissions, and rate limits",
		}
	}
	if len(degraded) > 0 {
		return Check{
			Name:   "v11_endpoints",
			Status: StatusWarn,
			Detail: fmt.Sprintf("%d/%d supported; degraded (404): %s", supported, total, strings.Join(degraded, ", ")),
		}
	}
	return Check{
		Name:   "v11_endpoints",
		Status: StatusOK,
		Detail: fmt.Sprintf("%d/%d endpoints supported (%s)", supported, total, strings.Join(v11ProbeEndpoints, ", ")),
	}
}

func checkScopeUUIDs(ctx context.Context, api ControllerAPI, scope *policy.PolicyScope, sitesPage unifi.PageResult) Check {
	siteSet := make(map[string]struct{}, len(sitesPage.Items))
	for _, raw := range sitesPage.Items {
		if id, ok := raw["id"].(string); ok && id != "" {
			siteSet[strings.ToLower(id)] = struct{}{}
		}
	}

	targetZonesBySite := make(map[string]map[string]struct{})
	referencedSites := make(map[string]struct{})
	for _, target := range scope.Targets {
		sID := strings.ToLower(target.SiteID)
		referencedSites[sID] = struct{}{}
		zones := targetZonesBySite[sID]
		if zones == nil {
			zones = make(map[string]struct{})
			targetZonesBySite[sID] = zones
		}
		zones[strings.ToLower(target.SourceZone)] = struct{}{}
		zones[strings.ToLower(target.DestinationZone)] = struct{}{}
	}
	for _, siteID := range scope.TrafficListSites {
		referencedSites[strings.ToLower(siteID)] = struct{}{}
	}

	siteIDs := make([]string, 0, len(referencedSites))
	for id := range referencedSites {
		siteIDs = append(siteIDs, id)
	}
	slices.Sort(siteIDs)

	var missing []string
	for _, sID := range siteIDs {
		if _, found := siteSet[sID]; !found {
			missing = append(missing, "site "+sID)
			continue
		}
		zonesWanted := targetZonesBySite[sID]
		if len(zonesWanted) == 0 {
			continue
		}
		zonesPage, err := api.GetAll(ctx, "/v1/sites/"+url.PathEscape(sID)+"/firewall/zones", nil)
		if err != nil {
			return Check{
				Name:   "scope_uuids",
				Status: StatusFail,
				Detail: fmt.Sprintf("failed to list firewall zones for site %s: %s", sID, safeAPIError(err, "request failed")),
				Fix:    "verify controller access to /v1/sites/{siteId}/firewall/zones",
			}
		}
		zoneSet := make(map[string]struct{}, len(zonesPage.Items))
		for _, raw := range zonesPage.Items {
			if id, ok := raw["id"].(string); ok && id != "" {
				zoneSet[strings.ToLower(id)] = struct{}{}
			}
		}
		wantedList := make([]string, 0, len(zonesWanted))
		for zID := range zonesWanted {
			wantedList = append(wantedList, zID)
		}
		slices.Sort(wantedList)
		for _, zID := range wantedList {
			if _, found := zoneSet[zID]; !found {
				missing = append(missing, fmt.Sprintf("zone %s (site %s)", zID, sID))
			}
		}
	}

	if len(missing) > 0 {
		detail := "missing on controller: " + strings.Join(missing, ", ")
		if sitesPage.Truncated {
			detail += " (/v1/sites was truncated)"
		}
		return Check{
			Name:   "scope_uuids",
			Status: StatusFail,
			Detail: detail,
			Fix:    "run unifi-agent-mcp init-scope to inspect current UUIDs and update UNIFI_FIREWALL_SCOPE_FILE",
		}
	}
	return Check{
		Name:   "scope_uuids",
		Status: StatusOK,
		Detail: fmt.Sprintf("%d target(s), %d traffic-list site(s), %d site(s) verified", len(scope.Targets), len(scope.TrafficListSites), len(siteIDs)),
	}
}

func checkServerBroker(ctx context.Context, brk ServerBrokerAPI) Check {
	_, err := brk.ListRequests(ctx, "", 1)
	if err == nil {
		return Check{
			Name:   "broker_mtls",
			Status: StatusOK,
			Detail: "mTLS broker reachable and supports GET /v1/unifi/requests",
		}
	}
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		switch apiErr.Code {
		case unifi.CodeBrokerUnsupported:
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    "upgrade privilege-broker to 0.12.0 or newer (GET /v1/unifi/requests is unsupported)",
			}
		case unifi.CodeBrokerRefused:
			fix := "check privilege-broker policy and audit log"
			if apiErr.HTTPStatus == http.StatusUnauthorized || apiErr.HTTPStatus == http.StatusForbidden {
				fix = "verify client certificate CN, CA trust, and requester source IP allowlist in privilege-broker unifi-policy.json"
			} else if apiErr.HTTPStatus == http.StatusBadRequest {
				fix = "check privilege-broker version and UniFi route configuration"
			}
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    fix,
			}
		case unifi.CodeBrokerRateLimited:
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    "wait briefly and retry doctor; broker rate limit reached",
			}
		}
	}
	return Check{
		Name:   "broker_mtls",
		Status: StatusFail,
		Detail: safeAPIError(err, "broker mTLS request failed"),
		Fix:    "verify UNIFI_BROKER_URL reachability, broker CA bundle, client certificate/key, and broker service status",
	}
}

func checkExecutorBroker(ctx context.Context, brk ExecutorBrokerAPI) Check {
	if brk == nil {
		return Check{
			Name:   "broker_mtls",
			Status: StatusFail,
			Detail: "broker client is not configured",
			Fix:    "check UNIFI_BROKER_* environment settings",
		}
	}
	ready, recoverIDs, err := brk.Work(ctx)
	if err == nil {
		return Check{
			Name:   "broker_mtls",
			Status: StatusOK,
			Detail: fmt.Sprintf("mTLS broker reachable (%d ready, %d recovery)", len(ready), len(recoverIDs)),
		}
	}
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		if apiErr.Code == unifi.CodeBrokerRefused && apiErr.HTTPStatus == http.StatusBadRequest {
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: "broker returned HTTP 400 (likely privilege-broker < 0.12.0 rejecting policy_batch capability token)",
				Fix:    "upgrade privilege-broker to 0.12.0 or newer so X-UniFi-Executor-Capabilities includes policy_batch",
			}
		}
		if apiErr.Code == unifi.CodeBrokerUnsupported {
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    "upgrade privilege-broker to 0.12.0 or newer",
			}
		}
		if apiErr.Code == unifi.CodeBrokerRefused && (apiErr.HTTPStatus == http.StatusUnauthorized || apiErr.HTTPStatus == http.StatusForbidden) {
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    "verify executor client certificate CN, CA trust, and executor_sources in privilege-broker unifi-policy.json",
			}
		}
		if apiErr.Code == unifi.CodeBrokerRateLimited {
			return Check{
				Name:   "broker_mtls",
				Status: StatusFail,
				Detail: apiErr.Error(),
				Fix:    "wait briefly and retry doctor; broker rate limit reached",
			}
		}
	}
	return Check{
		Name:   "broker_mtls",
		Status: StatusFail,
		Detail: safeAPIError(err, "broker mTLS work poll failed"),
		Fix:    "verify UNIFI_BROKER_URL reachability, broker CA bundle, client certificate/key, and broker service status",
	}
}

func controllerFixHint(err error, baseURL string, writeKey bool) string {
	apiErr, ok := errors.AsType[*unifi.APIError](err)
	if !ok {
		return "verify UNIFI_NETWORK_URL reachability, TLS, and firewall access from this host"
	}
	switch apiErr.Code {
	case unifi.CodeAPIUnsupported:
		if !strings.HasSuffix(strings.TrimRight(strings.TrimSpace(baseURL), "/"), integrationSuffix) {
			return "set UNIFI_NETWORK_URL to https://<controller>/proxy/network/integration"
		}
		return "verify the controller supports the UniFi Network Integration API /v1 endpoints"
	case unifi.CodeAuthFailed:
		if writeKey {
			return "check UNIFI_NETWORK_WRITE_KEY and confirm the API key is active with write access"
		}
		return "check UNIFI_NETWORK_API_KEY (Viewer role API key) and confirm the key is active"
	case unifi.CodeTLSFailed:
		return "run unifi-agent-mcp pin-cert --url <controller-https-url> --out <cert-path> or check system CA trust"
	case unifi.CodeRateLimited:
		return "wait briefly and retry doctor; controller rate limit reached"
	default:
		return "verify UNIFI_NETWORK_URL reachability, TLS, and firewall access from this host"
	}
}

func configFixHint(err error) string {
	setting := ""
	if cfgErr, ok := errors.AsType[*runtime.ConfigError](err); ok {
		setting = cfgErr.Setting
	} else if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		setting = apiErr.Setting
	}
	switch setting {
	case "UNIFI_NETWORK_URL":
		return "set UNIFI_NETWORK_URL to https://<controller>/proxy/network/integration"
	case "UNIFI_NETWORK_API_KEY", "UNIFI_NETWORK_API_KEY_FILE":
		return "set exactly one of UNIFI_NETWORK_API_KEY or UNIFI_NETWORK_API_KEY_FILE"
	case "UNIFI_NETWORK_WRITE_KEY", "UNIFI_NETWORK_WRITE_KEY_FILE":
		return "set exactly one of UNIFI_NETWORK_WRITE_KEY or UNIFI_NETWORK_WRITE_KEY_FILE"
	case "UNIFI_NETWORK_PINNED_CERT_FILE":
		return "run unifi-agent-mcp pin-cert --url <controller-https-url> --out <cert-path> and point UNIFI_NETWORK_PINNED_CERT_FILE to it"
	case "UNIFI_FIREWALL_SCOPE_FILE":
		return "run unifi-agent-mcp init-scope to generate a starter scope.json and verify its UUIDs"
	case "UNIFI_BROKER_URL", "UNIFI_BROKER_CA_FILE", "UNIFI_BROKER_CLIENT_CERT_FILE", "UNIFI_BROKER_CLIENT_KEY_FILE":
		return "verify broker HTTPS URL, CA bundle, and client mTLS certificate/key files"
	case "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE":
		return "point UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE to a single-line OpenSSH ssh-ed25519 public key"
	default:
		return "fix the named setting and re-run with --check"
	}
}

func safeConfigDetail(err error) string {
	if cfgErr, ok := errors.AsType[*runtime.ConfigError](err); ok {
		return cfgErr.Error()
	}
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		return apiErr.Error()
	}
	return "configuration validation failed"
}

func safeAPIError(err error, fallback string) string {
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		return apiErr.Error()
	}
	return fallback
}

func safeErrorCode(err error) string {
	if code := unifi.CodeOf(err); code != "" {
		return code
	}
	return unifi.CodeUpstreamUnavailable
}

func notChecked(name, prereq string) Check {
	return Check{
		Name:   name,
		Status: StatusNotChecked,
		Detail: "prerequisite " + prereq + " failed",
	}
}

func buildReport(checks []Check) Report {
	ok := true
	for _, c := range checks {
		if c.Status == StatusFail {
			ok = false
			break
		}
	}
	if checks == nil {
		checks = make([]Check, 0)
	}
	return Report{OK: ok, Checks: checks}
}

func resolveNow(now func() time.Time) func() time.Time {
	if now != nil {
		return now
	}
	return func() time.Time { return time.Now().UTC() }
}

// SanitizeText replaces control characters and bounds length so untrusted remote fields
// cannot inject terminal escapes or spoof doctor output lines.
func SanitizeText(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxSanitizedLen
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxLen {
			break
		}
		if unicode.IsControl(r) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return b.String()
}
