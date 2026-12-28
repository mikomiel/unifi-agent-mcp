package cli

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

const (
	placeholderRequesterCN = "CN=unifi-mcp.example.test"
	placeholderExecutorCN  = "CN=unifi-executor.example.test"
	placeholderSourceIP    = "198.51.100.10"
)

// InitScopeOptions configures RunInitScope for in-process testing and CLI execution.
type InitScopeOptions struct {
	Args       []string
	LoadClient func() (ControllerAPI, func(), error)
	Stdout     io.Writer
	Stderr     io.Writer
}

type initScopeFlags struct {
	outScope        string
	outBrokerPolicy string
	siteID          string
	sourceZone      string
	destinationZone string
}

// ScopeTemplate matches policy.ParseScope's strict schema with non-nil empty collections.
type ScopeTemplate struct {
	Targets               []policy.RuleTarget `json:"targets"`
	ProtectedPolicyIDs    []string            `json:"protected_policy_ids"`
	AllowReorder          bool                `json:"allow_reorder"`
	TrafficListSites      []string            `json:"traffic_list_sites"`
	TrafficListExceptions map[string][]string `json:"traffic_list_exceptions"`
}

// BrokerPolicyLabels maps site and zone UUIDs to human-readable controller names.
type BrokerPolicyLabels struct {
	Sites map[string]string `json:"sites"`
	Zones map[string]string `json:"zones"`
}

// BrokerPolicyTemplate mirrors scope.json targets into privilege-broker unifi-policy.json format.
type BrokerPolicyTemplate struct {
	Requesters       map[string][]string `json:"requesters"`
	Executor         string              `json:"executor"`
	ExecutorSources  []string            `json:"executor_sources"`
	Targets          []policy.RuleTarget `json:"targets"`
	AllowReorder     bool                `json:"allow_reorder"`
	TrafficListSites []string            `json:"traffic_list_sites"`
	Labels           BrokerPolicyLabels  `json:"labels"`
}

type discoveredZone struct {
	id   string
	name string
}

type discoveredSite struct {
	id    string
	name  string
	zones []discoveredZone
}

// RunInitScope implements `unifi-agent-mcp init-scope`.
// It reads sites and firewall zones with a Viewer API key, prints an aligned UUID table
// to stderr, and writes a starter scope.json (fail-closed empty targets unless an explicit
// --site-id/--source-zone/--destination-zone triple is passed) plus an optional mirrored
// privilege-broker unifi-policy.json.
func RunInitScope(ctx context.Context, opts InitScopeOptions) int {
	flags, helpText, showHelp, err := parseInitScopeFlags(opts.Args)
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
		return 2
	}
	if showHelp {
		if _, werr := io.WriteString(opts.Stdout, helpText); werr != nil {
			return 1
		}
		return 0
	}

	target, hasTarget, err := validateInitialTargetFlags(flags)
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
		return 2
	}
	if err := validateInitScopeOutputFlags(flags); err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
		return 2
	}

	api, cleanup, err := opts.LoadClient()
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", safeConfigDetail(err))
		return 2
	}
	if cleanup != nil {
		defer cleanup()
	}

	if err := preflightExclusiveOutputs(flags.outScope, flags.outBrokerPolicy); err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
		return 1
	}

	sites, truncated, err := discoverSitesAndZones(ctx, api)
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", safeAPIError(err, "failed to discover sites and firewall zones"))
		return 1
	}

	if hasTarget {
		if err := verifyDiscoveredTarget(sites, target); err != nil {
			_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
			return 1
		}
	}

	targets := make([]policy.RuleTarget, 0, 1)
	if hasTarget {
		targets = append(targets, target)
	}
	scopeDoc := ScopeTemplate{
		Targets:               targets,
		ProtectedPolicyIDs:    make([]string, 0),
		AllowReorder:          false,
		TrafficListSites:      make([]string, 0),
		TrafficListExceptions: make(map[string][]string),
	}
	scopeJSON, err := marshalPrettyJSON(scopeDoc)
	if err != nil {
		_, _ = fmt.Fprintln(opts.Stderr, "init-scope: failed to encode scope template")
		return 1
	}

	var policyJSON []byte
	if flags.outBrokerPolicy != "" {
		policyDoc := buildBrokerPolicyTemplate(sites, targets)
		policyJSON, err = marshalPrettyJSON(policyDoc)
		if err != nil {
			_, _ = fmt.Fprintln(opts.Stderr, "init-scope: failed to encode broker policy template")
			return 1
		}
	}

	if err := preflightExclusiveOutputs(flags.outScope, flags.outBrokerPolicy); err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
		return 1
	}

	if err := writeSiteZoneTable(opts.Stderr, sites, truncated); err != nil {
		return 1
	}

	if flags.outScope != "" {
		if err := WriteFileExclusive(flags.outScope, scopeJSON, 0o644); err != nil {
			_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
			return 1
		}
		if _, err := fmt.Fprintf(opts.Stderr, "wrote starter scope to %s\n", SanitizeText(flags.outScope, maxSanitizedLen)); err != nil {
			return 1
		}
	} else {
		if _, err := opts.Stdout.Write(scopeJSON); err != nil {
			return 1
		}
	}

	if !hasTarget {
		_, _ = fmt.Fprintln(opts.Stderr, "NOTE: Starter scope leaves targets and traffic_list_sites empty (fail-closed); add at least one {\"site_id\", \"source_zone\", \"destination_zone\"} entry (or traffic_list_sites UUID) before running --check.")
	}

	if flags.outBrokerPolicy != "" {
		if err := WriteFileExclusive(flags.outBrokerPolicy, policyJSON, 0o644); err != nil {
			_, _ = fmt.Fprintf(opts.Stderr, "init-scope: %s\n", err.Error())
			return 1
		}
		if _, err := fmt.Fprintf(opts.Stderr, "wrote broker policy template to %s\n", SanitizeText(flags.outBrokerPolicy, maxSanitizedLen)); err != nil {
			return 1
		}
		if !hasTarget {
			_, _ = fmt.Fprintf(opts.Stderr, "NOTE: Replace placeholder requesters, executor, and executor_sources and add at least one target or traffic_list_sites entry in %s before loading into privilege-broker.\n", SanitizeText(flags.outBrokerPolicy, maxSanitizedLen))
		} else {
			_, _ = fmt.Fprintf(opts.Stderr, "NOTE: Replace placeholder requesters, executor, and executor_sources in %s before loading into privilege-broker.\n", SanitizeText(flags.outBrokerPolicy, maxSanitizedLen))
		}
	}

	return 0
}

func parseInitScopeFlags(args []string) (initScopeFlags, string, bool, error) {
	fs := flag.NewFlagSet("unifi-agent-mcp init-scope", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		fmt.Fprintln(&out, "Usage: unifi-agent-mcp init-scope [--out-scope <path>] [--out-broker-policy <path>] [--site-id <uuid> --source-zone <uuid> --destination-zone <uuid>]")
		fmt.Fprintln(&out, "\nDiscover site and firewall zone UUIDs (read-only) and generate starter scope and broker policy files.")
		fmt.Fprintln(&out, "Reads UNIFI_NETWORK_URL, UNIFI_NETWORK_API_KEY*, UNIFI_NETWORK_PINNED_CERT_FILE, and UNIFI_NETWORK_TIMEOUT_SECONDS.")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var parsed initScopeFlags
	fs.StringVar(&parsed.outScope, "out-scope", "", "write starter scope.json to this new path without overwriting existing files (defaults to stdout)")
	fs.StringVar(&parsed.outBrokerPolicy, "out-broker-policy", "", "write mirrored privilege-broker unifi-policy.json template to this new path without overwriting existing files")
	fs.StringVar(&parsed.siteID, "site-id", "", "optional initial target site UUID (requires --source-zone and --destination-zone)")
	fs.StringVar(&parsed.sourceZone, "source-zone", "", "optional initial target source zone UUID")
	fs.StringVar(&parsed.destinationZone, "destination-zone", "", "optional initial target destination zone UUID")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return initScopeFlags{}, out.String(), true, nil
		}
		return initScopeFlags{}, "", false, errors.New(strings.TrimSpace(out.String()))
	}
	if fs.NArg() > 0 {
		return initScopeFlags{}, "", false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	parsed.outScope = strings.TrimSpace(parsed.outScope)
	parsed.outBrokerPolicy = strings.TrimSpace(parsed.outBrokerPolicy)
	parsed.siteID = strings.TrimSpace(parsed.siteID)
	parsed.sourceZone = strings.TrimSpace(parsed.sourceZone)
	parsed.destinationZone = strings.TrimSpace(parsed.destinationZone)
	return parsed, "", false, nil
}

func validateInitialTargetFlags(flags initScopeFlags) (policy.RuleTarget, bool, error) {
	setCount := 0
	for _, v := range []string{flags.siteID, flags.sourceZone, flags.destinationZone} {
		if v != "" {
			setCount++
		}
	}
	if setCount == 0 {
		return policy.RuleTarget{}, false, nil
	}
	if setCount != 3 {
		return policy.RuleTarget{}, false, errors.New("--site-id, --source-zone, and --destination-zone must be provided together")
	}
	siteID, err := policy.ParseUUID(flags.siteID)
	if err != nil {
		return policy.RuleTarget{}, false, errors.New("--site-id must be a UUID")
	}
	srcZone, err := policy.ParseUUID(flags.sourceZone)
	if err != nil {
		return policy.RuleTarget{}, false, errors.New("--source-zone must be a UUID")
	}
	dstZone, err := policy.ParseUUID(flags.destinationZone)
	if err != nil {
		return policy.RuleTarget{}, false, errors.New("--destination-zone must be a UUID")
	}
	return policy.RuleTarget{
		SiteID:          siteID,
		SourceZone:      srcZone,
		DestinationZone: dstZone,
	}, true, nil
}

func validateInitScopeOutputFlags(flags initScopeFlags) error {
	if flags.outScope == "" || flags.outBrokerPolicy == "" {
		return nil
	}
	if canonicalOutputPath(flags.outScope) == canonicalOutputPath(flags.outBrokerPolicy) {
		return errors.New("--out-scope and --out-broker-policy must point to different paths")
	}
	return nil
}

func canonicalOutputPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(abs))
	}
	return abs
}

func preflightExclusiveOutputs(paths ...string) error {
	for _, p := range paths {
		clean := strings.TrimSpace(p)
		if clean == "" {
			continue
		}
		if _, err := os.Lstat(clean); err == nil {
			return fmt.Errorf("refusing to overwrite existing file %s; remove or back it up first", SanitizeText(clean, maxSanitizedLen))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot inspect output path %s", SanitizeText(clean, maxSanitizedLen))
		}
		info, err := os.Stat(filepath.Dir(clean))
		if err != nil || !info.IsDir() {
			return fmt.Errorf("output directory does not exist for %s", SanitizeText(clean, maxSanitizedLen))
		}
	}
	return nil
}

func discoverSitesAndZones(ctx context.Context, api ControllerAPI) ([]discoveredSite, bool, error) {
	sitesPage, err := api.GetAll(ctx, "/v1/sites", nil)
	if err != nil {
		return nil, false, err
	}
	truncated := sitesPage.Truncated
	sites := make([]discoveredSite, 0, len(sitesPage.Items))
	for _, rawSite := range sitesPage.Items {
		rawID, _ := rawSite["id"].(string)
		if rawID == "" {
			continue
		}
		siteID := strings.ToLower(rawID)
		if norm, err := policy.ParseUUID(rawID); err == nil {
			siteID = norm
		}
		siteName := pickDisplayName(rawSite, "name", "internalReference")
		zonesPage, err := api.GetAll(ctx, "/v1/sites/"+url.PathEscape(rawID)+"/firewall/zones", nil)
		if err != nil {
			return nil, false, err
		}
		truncated = truncated || zonesPage.Truncated
		zones := make([]discoveredZone, 0, len(zonesPage.Items))
		for _, rawZone := range zonesPage.Items {
			rawZID, _ := rawZone["id"].(string)
			if rawZID == "" {
				continue
			}
			zoneID := strings.ToLower(rawZID)
			if norm, err := policy.ParseUUID(rawZID); err == nil {
				zoneID = norm
			}
			zones = append(zones, discoveredZone{
				id:   zoneID,
				name: pickDisplayName(rawZone, "name"),
			})
		}
		slices.SortFunc(zones, func(a, b discoveredZone) int {
			if c := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); c != 0 {
				return c
			}
			return strings.Compare(a.id, b.id)
		})
		sites = append(sites, discoveredSite{
			id:    siteID,
			name:  siteName,
			zones: zones,
		})
	}
	slices.SortFunc(sites, func(a, b discoveredSite) int {
		if c := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	return sites, truncated, nil
}

func verifyDiscoveredTarget(sites []discoveredSite, target policy.RuleTarget) error {
	for _, s := range sites {
		if s.id != target.SiteID {
			continue
		}
		var foundSrc, foundDst bool
		for _, z := range s.zones {
			if z.id == target.SourceZone {
				foundSrc = true
			}
			if z.id == target.DestinationZone {
				foundDst = true
			}
		}
		if !foundSrc {
			return fmt.Errorf("source zone %s not found on site %s", target.SourceZone, target.SiteID)
		}
		if !foundDst {
			return fmt.Errorf("destination zone %s not found on site %s", target.DestinationZone, target.SiteID)
		}
		return nil
	}
	return fmt.Errorf("site %s not found on controller", target.SiteID)
}

func writeSiteZoneTable(w io.Writer, sites []discoveredSite, truncated bool) error {
	if len(sites) == 0 {
		if _, err := fmt.Fprintln(w, "No sites discovered on controller."); err != nil {
			return err
		}
		_, err := fmt.Fprintln(w, "NOTE: Admit only intended data zone pairs into targets; keep Gateway/management zones outside targets.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "SITE_UUID\tSITE_NAME\tZONE_UUID\tZONE_NAME"); err != nil {
		return err
	}
	for _, s := range sites {
		sName := SanitizeText(s.name, maxSanitizedLen)
		if len(s.zones) == 0 {
			if _, err := fmt.Fprintf(tw, "%s\t%s\t-\t-\n", SanitizeText(s.id, maxSanitizedLen), sName); err != nil {
				return err
			}
			continue
		}
		for _, z := range s.zones {
			if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", SanitizeText(s.id, maxSanitizedLen), sName, SanitizeText(z.id, maxSanitizedLen), SanitizeText(z.name, maxSanitizedLen)); err != nil {
				return err
			}
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if truncated {
		if _, err := fmt.Fprintln(w, "WARNING: controller response was truncated; not all sites or zones may be listed."); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, "NOTE: Admit only intended data zone pairs into targets; keep Gateway/management zones outside targets.")
	return err
}

func buildBrokerPolicyTemplate(sites []discoveredSite, targets []policy.RuleTarget) BrokerPolicyTemplate {
	const maxBrokerLabelLen = 128
	siteLabels := make(map[string]string, len(sites))
	zoneLabels := make(map[string]string)
	for _, s := range sites {
		if label := SanitizeText(s.name, maxBrokerLabelLen); label != "" {
			siteLabels[s.id] = label
		}
		for _, z := range s.zones {
			if label := SanitizeText(z.name, maxBrokerLabelLen); label != "" {
				zoneLabels[z.id] = label
			}
		}
	}
	mirrored := make([]policy.RuleTarget, len(targets))
	copy(mirrored, targets)
	return BrokerPolicyTemplate{
		Requesters: map[string][]string{
			placeholderRequesterCN: {placeholderSourceIP},
		},
		Executor:         placeholderExecutorCN,
		ExecutorSources:  []string{placeholderSourceIP},
		Targets:          mirrored,
		AllowReorder:     false,
		TrafficListSites: make([]string, 0),
		Labels: BrokerPolicyLabels{
			Sites: siteLabels,
			Zones: zoneLabels,
		},
	}
}

func marshalPrettyJSON(v any) ([]byte, error) {
	encoded, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func pickDisplayName(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
