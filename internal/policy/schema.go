package policy

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var (
	macRegexp      = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$`)
	dateRegexp     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	timeRegexp     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	typenameRegexp = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
	regionRegexp   = regexp.MustCompile(`^[A-Z]{2}$`)
	labelRegexp    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

	sharedProtocols = []string{
		"AH", "DCCP", "EIGRP", "ESP", "GRE", "IPCOMP", "ISIS", "L2TP", "MANET",
		"MOBILITY_HEADER", "MPLS_IN_IP", "OSPF", "PIM", "RSVP", "SCTP", "SHIM6",
		"TCP", "UDP", "VRRP",
	}
	ipv4OnlyProtocols = []string{
		"AX_25", "DDP", "EGP", "ENCAP", "ETHERIP", "FC", "GGP", "HIP", "HMP",
		"ICMP", "IDPR_CMTP", "IDRP", "IGMP", "IGP", "IP", "IPENCAP", "IPIP",
		"ISO_TP4", "PUP", "RDP", "ROHC", "RSPF", "SKIP", "ST", "UDPLITE",
		"VMTP", "WESP", "XNS_IDP", "XTP",
	}
	ipv6OnlyProtocols = []string{
		"ICMPV6", "IPV6", "IPV6_FRAG", "IPV6_NONXT", "IPV6_OPTS", "IPV6_ROUTE",
	}

	namedProtocolsByVersion = buildProtocolSets()

	allowedWeekdays = map[string]struct{}{
		"MONDAY": {}, "TUESDAY": {}, "WEDNESDAY": {}, "THURSDAY": {},
		"FRIDAY": {}, "SATURDAY": {}, "SUNDAY": {},
	}
	allowedConnStates = map[string]struct{}{
		"NEW": {}, "INVALID": {}, "ESTABLISHED": {}, "RELATED": {},
	}
	allowedIpsecFilters = map[string]struct{}{
		"MATCH_ENCRYPTED": {}, "MATCH_NOT_ENCRYPTED": {},
	}
	allowedPolicyFields = map[string]struct{}{
		"name": {}, "description": {}, "enabled": {}, "loggingEnabled": {},
		"reportFlowEnabled": {}, "action": {}, "source": {}, "destination": {},
		"ipProtocolScope": {}, "connectionStateFilter": {}, "ipsecFilter": {},
		"schedule": {},
	}
	allowedEditFields = map[string]struct{}{
		"name": {}, "description": {}, "enabled": {}, "loggingEnabled": {},
		"reportFlowEnabled": {}, "action": {}, "ipProtocolScope": {},
		"connectionStateFilter": {}, "ipsecFilter": {}, "schedule": {},
		"sourceTrafficFilter": {}, "destinationTrafficFilter": {}, "clear": {},
	}
	allowedClearFields = map[string]struct{}{
		"description": {}, "connectionStateFilter": {}, "ipsecFilter": {},
		"schedule": {}, "sourceTrafficFilter": {}, "destinationTrafficFilter": {},
		"reportFlowEnabled": {},
	}
	unorderedArrayKeys = map[string]struct{}{
		"items":                  {},
		"connectionStateFilter":  {},
		"networkIds":             {},
		"macAddresses":           {},
		"vpnServerIds":           {},
		"repeatOnDays":           {},
		"regions":                {},
		"applicationIds":         {},
		"applicationCategoryIds": {},
		"domains":                {},
		"siteToSiteVpnTunnelIds": {},
	}
)

func buildProtocolSets() map[string]map[string]struct{} {
	makeSet := func(groups ...[]string) map[string]struct{} {
		set := make(map[string]struct{})
		for _, g := range groups {
			for _, p := range g {
				set[p] = struct{}{}
			}
		}
		return set
	}
	return map[string]map[string]struct{}{
		"IPV4":          makeSet(sharedProtocols, ipv4OnlyProtocols),
		"IPV6":          makeSet(sharedProtocols, ipv6OnlyProtocols),
		"IPV4_AND_IPV6": makeSet(sharedProtocols),
	}
}

// SchemaError reports a policy or traffic-list validation error using only field paths
// and fixed reasons without echoing caller values.
type SchemaError struct {
	Path   string
	Reason string
}

func (e *SchemaError) Error() string {
	if e.Path == "" {
		return e.Reason
	}
	return fmt.Sprintf("invalid at %s: %s", e.Path, e.Reason)
}

func schemaErr(path, reason string) error {
	return &SchemaError{Path: path, Reason: reason}
}

// ListReference names a traffic matching list referenced by a policy body.
type ListReference struct {
	Kind   string // "ip" or "port"
	ListID string
}

// DecodeStrictObject parses raw JSON bytes into a map[string]any, rejecting duplicate keys,
// trailing data, and non-object roots while keeping integer tokens as int64 and float tokens
// as float64 so strict integer checks reject 443.0.
func DecodeStrictObject(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, schemaErr("", "input is empty")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	val, err := readStrictValue(dec, "")
	if err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, schemaErr("", "unexpected trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, schemaErr("", "must be a JSON object")
	}
	return obj, nil
}

func readStrictValue(dec *jsontext.Decoder, path string) (any, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, schemaErr(path, "invalid JSON")
	}
	switch tok.Kind() {
	case 'n':
		return nil, nil
	case 't', 'f':
		return tok.Bool(), nil
	case '"':
		return tok.String(), nil
	case '0':
		raw := tok.String()
		if !strings.ContainsAny(raw, ".eE") {
			i, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return nil, schemaErr(path, "integer out of range")
			}
			return i, nil
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, schemaErr(path, "invalid number")
		}
		return f, nil
	case '[':
		out := make([]any, 0)
		idx := 0
		for dec.PeekKind() != ']' {
			if dec.PeekKind() == 0 {
				return nil, schemaErr(path, "unterminated array")
			}
			item, err := readStrictValue(dec, joinPath(path, strconv.Itoa(idx)))
			if err != nil {
				return nil, err
			}
			out = append(out, item)
			idx++
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, schemaErr(path, "invalid JSON")
		}
		return out, nil
	case '{':
		out := make(map[string]any)
		for dec.PeekKind() != '}' {
			if dec.PeekKind() == 0 {
				return nil, schemaErr(path, "unterminated object")
			}
			keyTok, err := dec.ReadToken()
			if err != nil || keyTok.Kind() != '"' {
				return nil, schemaErr(path, "object key must be a string")
			}
			key := keyTok.String()
			if _, exists := out[key]; exists {
				return nil, schemaErr(path, "duplicate object key")
			}
			// Never derive decode-error paths from arbitrary JSON key names so caller text cannot leak.
			val, err := readStrictValue(dec, path)
			if err != nil {
				return nil, err
			}
			out[key] = val
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, schemaErr(path, "invalid JSON")
		}
		return out, nil
	default:
		return nil, schemaErr(path, "invalid JSON")
	}
}

func joinPath(base, seg string) string {
	if base == "" {
		return seg
	}
	return base + "." + seg
}

func rejectUnknownKeys(obj map[string]any, allowed map[string]struct{}, path string) error {
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			// Do not echo unknown key names in case they hold caller-supplied sensitive text.
			return schemaErr(path, "unknown field")
		}
	}
	return nil
}

func allowKeys(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

func requireObject(raw any, path string) (map[string]any, error) {
	if raw == nil {
		return nil, schemaErr(path, "must be an object")
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil, schemaErr(path, "must be an object")
	}
	return obj, nil
}

func decodeStrictString(raw any, path string) (string, error) {
	s, ok := raw.(string)
	if !ok {
		return "", schemaErr(path, "must be a string")
	}
	return s, nil
}

func decodeStrictBool(raw any, path string) (bool, error) {
	b, ok := raw.(bool)
	if !ok {
		return false, schemaErr(path, "must be a boolean")
	}
	return b, nil
}

func decodeStrictInt(raw any, path string) (int, error) {
	switch tv := raw.(type) {
	case int:
		return tv, nil
	case int8:
		return int(tv), nil
	case int16:
		return int(tv), nil
	case int32:
		return int(tv), nil
	case int64:
		if int64(int(tv)) != tv {
			return 0, schemaErr(path, "integer out of range")
		}
		return int(tv), nil
	case uint:
		i := int(tv)
		if i < 0 || uint(i) != tv {
			return 0, schemaErr(path, "integer out of range")
		}
		return i, nil
	case uint8:
		return int(tv), nil
	case uint16:
		return int(tv), nil
	case uint32:
		i := int(tv)
		if i < 0 || uint32(i) != tv {
			return 0, schemaErr(path, "integer out of range")
		}
		return i, nil
	case uint64:
		i := int(tv)
		if i < 0 || uint64(i) != tv {
			return 0, schemaErr(path, "integer out of range")
		}
		return i, nil
	case jsontext.Value:
		s := strings.TrimSpace(string(tv))
		if s == "" || strings.ContainsAny(s, ".eE\"tfn") {
			return 0, schemaErr(path, "must be an integer")
		}
		i, err := strconv.Atoi(s)
		if err != nil {
			return 0, schemaErr(path, "must be an integer")
		}
		return i, nil
	default:
		return 0, schemaErr(path, "must be an integer")
	}
}

func requireSlice(raw any, path string, minLen, maxLen int) ([]any, error) {
	items, ok := raw.([]any)
	if !ok || items == nil {
		return nil, schemaErr(path, "must be an array")
	}
	if len(items) < minLen || len(items) > maxLen {
		return nil, schemaErr(path, fmt.Sprintf("must contain between %d and %d items", minLen, maxLen))
	}
	return items, nil
}

func parseName(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(s)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > 128 {
		return "", schemaErr(path, "must be 1 to 128 characters")
	}
	return trimmed, nil
}

func parseOptionalDescription(raw any, path string) (string, bool, error) {
	if raw == nil {
		return "", false, nil
	}
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", false, err
	}
	if utf8.RuneCountInString(s) > 512 {
		return "", false, schemaErr(path, "must be at most 512 characters")
	}
	return s, true, nil
}

func parseCanonicalIP(raw any, path string) (netip.Addr, string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return netip.Addr{}, "", err
	}
	if strings.ContainsRune(s, '%') {
		return netip.Addr{}, "", schemaErr(path, "scoped IPv6 addresses are not supported")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, "", schemaErr(path, "must be a valid IP address")
	}
	return addr, addr.String(), nil
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseCanonicalSubnet(raw any, path string) (netip.Prefix, string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return netip.Prefix{}, "", err
	}
	if strings.ContainsRune(s, '%') {
		return netip.Prefix{}, "", schemaErr(path, "scoped IPv6 subnets are not supported")
	}
	addrStr, maskStr, hasSlash := strings.Cut(s, "/")
	if !hasSlash {
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
		}
		prefix := netip.PrefixFrom(addr, addr.BitLen())
		return prefix, prefix.String(), nil
	}
	if maskStr == "" || strings.ContainsRune(maskStr, '/') {
		return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
	}
	addr, err := netip.ParseAddr(addrStr)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
	}
	var prefixBits int
	if isASCIIDigits(maskStr) {
		prefixBits, err = strconv.Atoi(maskStr)
		if err != nil || prefixBits < 0 || prefixBits > addr.BitLen() {
			return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
		}
	} else if addr.Is4() {
		maskAddr, err := netip.ParseAddr(maskStr)
		if err != nil || !maskAddr.Is4() {
			return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
		}
		b := maskAddr.As4()
		m := binary.BigEndian.Uint32(b[:])
		inv := ^m
		switch {
		case inv&(inv+1) == 0:
			prefixBits = bits.OnesCount32(m)
		case m&(m+1) == 0:
			prefixBits = bits.LeadingZeros32(m)
		default:
			return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
		}
	} else {
		return netip.Prefix{}, "", schemaErr(path, "must be a valid CIDR subnet")
	}
	prefix := netip.PrefixFrom(addr, prefixBits)
	if prefix.Masked() != prefix {
		return netip.Prefix{}, "", schemaErr(path, "subnet must not set host bits")
	}
	return prefix, prefix.String(), nil
}

func parseCanonicalMAC(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	if !macRegexp.MatchString(s) {
		return "", schemaErr(path, "must be six colon-separated hex octets")
	}
	return strings.ToLower(s), nil
}

func parseIPv6IID(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(s, '%') {
		return "", schemaErr(path, "scoped IPv6 interface identifiers are not supported")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return "", schemaErr(path, "must be a valid IPv6 interface identifier")
	}
	b := addr.As16()
	var zeroPrefix [8]byte
	if [8]byte(b[:8]) != zeroPrefix || [8]byte(b[8:]) == zeroPrefix {
		return "", schemaErr(path, "must specify a non-zero 64-bit IPv6 interface identifier")
	}
	return addr.String(), nil
}

func parseCanonicalDomain(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	lower := strings.ToLower(s)
	if len(lower) < 1 || len(lower) > 253 {
		return "", schemaErr(path, "must be a valid domain or wildcard hostname")
	}
	host := lower
	if after, ok := strings.CutPrefix(lower, "*."); ok {
		host = after
		if host == "" {
			return "", schemaErr(path, "must be a valid domain or wildcard hostname")
		}
	}
	if strings.ContainsRune(host, '*') {
		return "", schemaErr(path, "wildcard is allowed only as a leading label")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !labelRegexp.MatchString(label) {
			return "", schemaErr(path, "must be a valid domain or wildcard hostname")
		}
	}
	return lower, nil
}

func parseISODate(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	if !dateRegexp.MatchString(s) {
		return "", schemaErr(path, "must use YYYY-MM-DD format")
	}
	if parsed, err := time.Parse("2006-01-02", s); err != nil || parsed.Year() < 1 {
		return "", schemaErr(path, "must be a real calendar date")
	}
	return s, nil
}

func parsePort(raw any, path string) (int, error) {
	port, err := decodeStrictInt(raw, path)
	if err != nil {
		return 0, err
	}
	if port < 1 || port > 65535 {
		return 0, schemaErr(path, "must be between 1 and 65535")
	}
	return port, nil
}

func parseUniqueUUIDs(raw any, path string, maxLen int) ([]any, error) {
	items, err := requireSlice(raw, path, 1, maxLen)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]any, 0, len(items))
	for i, item := range items {
		itemPath := joinPath(path, strconv.Itoa(i))
		s, err := decodeStrictString(item, itemPath)
		if err != nil {
			return nil, err
		}
		norm, err := ParseUUID(s)
		if err != nil {
			return nil, schemaErr(itemPath, err.Error())
		}
		if _, dup := seen[norm]; dup {
			return nil, schemaErr(path, "members must be unique after canonicalization")
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func parseUniqueStrings(raw any, path string, maxLen int, parse func(any, string) (string, error)) ([]any, error) {
	items, err := requireSlice(raw, path, 1, maxLen)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]any, 0, len(items))
	for i, item := range items {
		val, err := parse(item, joinPath(path, strconv.Itoa(i)))
		if err != nil {
			return nil, err
		}
		if _, dup := seen[val]; dup {
			return nil, schemaErr(path, "members must be unique after canonicalization")
		}
		seen[val] = struct{}{}
		out = append(out, val)
	}
	return out, nil
}

func parseUniqueEnum(raw any, path string, maxLen int, allowed map[string]struct{}) ([]any, error) {
	return parseUniqueStrings(raw, path, maxLen, func(item any, itemPath string) (string, error) {
		s, err := decodeStrictString(item, itemPath)
		if err != nil {
			return "", err
		}
		if _, ok := allowed[s]; !ok {
			return "", schemaErr(itemPath, "unsupported enum value")
		}
		return s, nil
	})
}

func parseUniquePositiveInts(raw any, path string, maxLen int) ([]any, error) {
	items, err := requireSlice(raw, path, 1, maxLen)
	if err != nil {
		return nil, err
	}
	seen := make(map[int]struct{}, len(items))
	out := make([]any, 0, len(items))
	for i, item := range items {
		itemPath := joinPath(path, strconv.Itoa(i))
		v, err := decodeStrictInt(item, itemPath)
		if err != nil {
			return nil, err
		}
		if v <= 0 {
			return nil, schemaErr(itemPath, "must be a positive integer")
		}
		if _, dup := seen[v]; dup {
			return nil, schemaErr(path, "members must be unique after canonicalization")
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

func parseUniqueCanonicalObjects(items []any, path string) error {
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		raw, err := CanonicalJSON(item)
		if err != nil {
			return schemaErr(path, "item cannot be canonicalized")
		}
		key := string(raw)
		if _, dup := seen[key]; dup {
			return schemaErr(path, "members must be unique after canonicalization")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func parseAction(raw any) (map[string]any, error) {
	obj, err := requireObject(raw, "action")
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], "action.type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "ALLOW":
		if err := rejectUnknownKeys(obj, allowKeys("type", "allowReturnTraffic"), "action"); err != nil {
			return nil, err
		}
		ret, err := decodeStrictBool(obj["allowReturnTraffic"], "action.allowReturnTraffic")
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "ALLOW", "allowReturnTraffic": ret}, nil
	case "BLOCK", "REJECT":
		if err := rejectUnknownKeys(obj, allowKeys("type"), "action"); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind}, nil
	default:
		return nil, schemaErr("action.type", "unsupported action type")
	}
}

func parseIPProtocolScope(raw any) (map[string]any, string, error) {
	obj, err := requireObject(raw, "ipProtocolScope")
	if err != nil {
		return nil, "", err
	}
	if err := rejectUnknownKeys(obj, allowKeys("ipVersion", "protocolFilter"), "ipProtocolScope"); err != nil {
		return nil, "", err
	}
	version, err := decodeStrictString(obj["ipVersion"], "ipProtocolScope.ipVersion")
	if err != nil {
		return nil, "", err
	}
	allowedProtos, ok := namedProtocolsByVersion[version]
	if !ok {
		return nil, "", schemaErr("ipProtocolScope.ipVersion", "unsupported IP version")
	}
	out := map[string]any{"ipVersion": version}
	if rawFilter, present := obj["protocolFilter"]; present && rawFilter != nil {
		pf, err := parseProtocolFilter(rawFilter, version, allowedProtos)
		if err != nil {
			return nil, "", err
		}
		out["protocolFilter"] = pf
	}
	return out, version, nil
}

func parseProtocolFilter(raw any, version string, allowedProtos map[string]struct{}) (map[string]any, error) {
	const path = "ipProtocolScope.protocolFilter"
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "NAMED_PROTOCOL":
		if err := rejectUnknownKeys(obj, allowKeys("type", "protocol", "matchOpposite", "typenameFilter"), path); err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(obj["matchOpposite"], path+".matchOpposite")
		if err != nil {
			return nil, err
		}
		protoObj, err := requireObject(obj["protocol"], path+".protocol")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(protoObj, allowKeys("name", "typenameFilter"), path+".protocol"); err != nil {
			return nil, err
		}
		name, err := decodeStrictString(protoObj["name"], path+".protocol.name")
		if err != nil {
			return nil, err
		}
		if _, ok := allowedProtos[name]; !ok {
			return nil, schemaErr(path+".protocol.name", "protocol is not allowed for the selected ipVersion")
		}
		outerType, hasOuter := obj["typenameFilter"]
		innerType, hasInner := protoObj["typenameFilter"]
		hasOuterSet := hasOuter && outerType != nil
		hasInnerSet := hasInner && innerType != nil
		if hasOuterSet && hasInnerSet {
			return nil, schemaErr(path+".typenameFilter", "cannot be set both on protocolFilter and protocol")
		}
		protoOut := map[string]any{"name": name}
		out := map[string]any{
			"type":          "NAMED_PROTOCOL",
			"protocol":      protoOut,
			"matchOpposite": matchOpp,
		}
		if hasOuterSet || hasInnerSet {
			if !((version == "IPV4" && name == "ICMP") || (version == "IPV6" && name == "ICMPV6")) {
				return nil, schemaErr(path+".typenameFilter", "allowed only for ICMP on IPV4 or ICMPV6 on IPV6")
			}
			val := outerType
			tPath := path + ".typenameFilter"
			target := out
			if hasInnerSet {
				val = innerType
				tPath = path + ".protocol.typenameFilter"
				target = protoOut
			}
			tn, err := decodeStrictString(val, tPath)
			if err != nil {
				return nil, err
			}
			if !typenameRegexp.MatchString(tn) {
				return nil, schemaErr(tPath, "invalid ICMP type name filter")
			}
			target["typenameFilter"] = tn
		}
		return out, nil
	case "PRESET":
		if err := rejectUnknownKeys(obj, allowKeys("type", "preset"), path); err != nil {
			return nil, err
		}
		presetObj, err := requireObject(obj["preset"], path+".preset")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(presetObj, allowKeys("name"), path+".preset"); err != nil {
			return nil, err
		}
		name, err := decodeStrictString(presetObj["name"], path+".preset.name")
		if err != nil {
			return nil, err
		}
		if name != "TCP_UDP" {
			return nil, schemaErr(path+".preset.name", "must be TCP_UDP")
		}
		return map[string]any{"type": "PRESET", "preset": map[string]any{"name": "TCP_UDP"}}, nil
	case "PROTOCOL_NUMBER":
		if err := rejectUnknownKeys(obj, allowKeys("type", "protocolNumber", "matchOpposite"), path); err != nil {
			return nil, err
		}
		num, err := decodeStrictInt(obj["protocolNumber"], path+".protocolNumber")
		if err != nil {
			return nil, err
		}
		if num < 0 || num > 255 {
			return nil, schemaErr(path+".protocolNumber", "must be between 0 and 255")
		}
		matchOpp, err := decodeStrictBool(obj["matchOpposite"], path+".matchOpposite")
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "PROTOCOL_NUMBER", "protocolNumber": num, "matchOpposite": matchOpp}, nil
	default:
		return nil, schemaErr(path+".type", "unsupported protocol filter type")
	}
}

func parsePortItem(raw any, path string) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "PORT_NUMBER":
		if err := rejectUnknownKeys(obj, allowKeys("type", "value"), path); err != nil {
			return nil, err
		}
		v, err := parsePort(obj["value"], path+".value")
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "PORT_NUMBER", "value": v}, nil
	case "PORT_NUMBER_RANGE":
		if err := rejectUnknownKeys(obj, allowKeys("type", "start", "stop"), path); err != nil {
			return nil, err
		}
		start, err := parsePort(obj["start"], path+".start")
		if err != nil {
			return nil, err
		}
		stop, err := parsePort(obj["stop"], path+".stop")
		if err != nil {
			return nil, err
		}
		if start > stop {
			return nil, schemaErr(path, "port range must not stop below its start")
		}
		return map[string]any{"type": "PORT_NUMBER_RANGE", "start": start, "stop": stop}, nil
	default:
		return nil, schemaErr(path+".type", "unsupported port item type")
	}
}

func parseIPItem(raw any, path string) (map[string]any, bool, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, false, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, false, err
	}
	switch kind {
	case "IP_ADDRESS":
		if err := rejectUnknownKeys(obj, allowKeys("type", "value"), path); err != nil {
			return nil, false, err
		}
		addr, text, err := parseCanonicalIP(obj["value"], path+".value")
		if err != nil {
			return nil, false, err
		}
		return map[string]any{"type": "IP_ADDRESS", "value": text}, addr.Is6(), nil
	case "SUBNET":
		if err := rejectUnknownKeys(obj, allowKeys("type", "value"), path); err != nil {
			return nil, false, err
		}
		prefix, text, err := parseCanonicalSubnet(obj["value"], path+".value")
		if err != nil {
			return nil, false, err
		}
		return map[string]any{"type": "SUBNET", "value": text}, prefix.Addr().Is6(), nil
	case "IP_ADDRESS_RANGE":
		if err := rejectUnknownKeys(obj, allowKeys("type", "start", "stop"), path); err != nil {
			return nil, false, err
		}
		start, startText, err := parseCanonicalIP(obj["start"], path+".start")
		if err != nil {
			return nil, false, err
		}
		stop, stopText, err := parseCanonicalIP(obj["stop"], path+".stop")
		if err != nil {
			return nil, false, err
		}
		if start.Is4() != stop.Is4() {
			return nil, false, schemaErr(path, "address range needs one address family")
		}
		if start.Compare(stop) > 0 {
			return nil, false, schemaErr(path, "address range must not stop below its start")
		}
		return map[string]any{"type": "IP_ADDRESS_RANGE", "start": startText, "stop": stopText}, start.Is6(), nil
	default:
		return nil, false, schemaErr(path+".type", "unsupported IP item type")
	}
}

func parseTrafficListFilter(obj map[string]any, path string) (map[string]any, error) {
	if err := rejectUnknownKeys(obj, allowKeys("type", "matchOpposite", "trafficMatchingListId"), path); err != nil {
		return nil, err
	}
	matchOpp, err := decodeStrictBool(obj["matchOpposite"], path+".matchOpposite")
	if err != nil {
		return nil, err
	}
	rawID, err := decodeStrictString(obj["trafficMatchingListId"], path+".trafficMatchingListId")
	if err != nil {
		return nil, err
	}
	id, err := ParseUUID(rawID)
	if err != nil {
		return nil, schemaErr(path+".trafficMatchingListId", err.Error())
	}
	return map[string]any{
		"type":                  "TRAFFIC_MATCHING_LIST",
		"matchOpposite":         matchOpp,
		"trafficMatchingListId": id,
	}, nil
}

func parsePortFilter(raw any, path string) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "TRAFFIC_MATCHING_LIST":
		return parseTrafficListFilter(obj, path)
	case "PORTS":
		if err := rejectUnknownKeys(obj, allowKeys("type", "matchOpposite", "items"), path); err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(obj["matchOpposite"], path+".matchOpposite")
		if err != nil {
			return nil, err
		}
		rawItems, err := requireSlice(obj["items"], path+".items", 1, unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(rawItems))
		for i, rawItem := range rawItems {
			item, err := parsePortItem(rawItem, joinPath(path+".items", strconv.Itoa(i)))
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		if err := parseUniqueCanonicalObjects(items, path+".items"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "PORTS", "matchOpposite": matchOpp, "items": items}, nil
	default:
		return nil, schemaErr(path+".type", "unsupported port filter type")
	}
}

func parseIPAddressFilter(raw any, path, ipVersion string) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "TRAFFIC_MATCHING_LIST":
		return parseTrafficListFilter(obj, path)
	case "IP_ADDRESSES":
		if err := rejectUnknownKeys(obj, allowKeys("type", "matchOpposite", "items"), path); err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(obj["matchOpposite"], path+".matchOpposite")
		if err != nil {
			return nil, err
		}
		rawItems, err := requireSlice(obj["items"], path+".items", 1, unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(rawItems))
		for i, rawItem := range rawItems {
			itemPath := joinPath(path+".items", strconv.Itoa(i))
			item, isV6, err := parseIPItem(rawItem, itemPath)
			if err != nil {
				return nil, err
			}
			if ipVersion == "IPV4" && isV6 {
				return nil, schemaErr(itemPath, "IPv6 address does not fit IPV4")
			}
			if ipVersion == "IPV6" && !isV6 {
				return nil, schemaErr(itemPath, "IPv4 address does not fit IPV6")
			}
			items = append(items, item)
		}
		if err := parseUniqueCanonicalObjects(items, path+".items"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "IP_ADDRESSES", "matchOpposite": matchOpp, "items": items}, nil
	default:
		return nil, schemaErr(path+".type", "unsupported IP address filter type")
	}
}

func parseOptionalMatchOpposite(obj, out map[string]any, path string) error {
	if raw, present := obj["matchOpposite"]; present && raw != nil {
		v, err := decodeStrictBool(raw, path+".matchOpposite")
		if err != nil {
			return err
		}
		out["matchOpposite"] = v
	}
	return nil
}

func parseOptionalPortFilter(obj, out map[string]any, path string) error {
	if raw, present := obj["portFilter"]; present && raw != nil {
		pf, err := parsePortFilter(raw, path+".portFilter")
		if err != nil {
			return err
		}
		out["portFilter"] = pf
	}
	return nil
}

func parseSide(raw any, path, ipVersion string, isSource bool) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	if err := rejectUnknownKeys(obj, allowKeys("zoneId", "trafficFilter"), path); err != nil {
		return nil, err
	}
	rawZone, err := decodeStrictString(obj["zoneId"], path+".zoneId")
	if err != nil {
		return nil, err
	}
	zoneID, err := ParseUUID(rawZone)
	if err != nil {
		return nil, schemaErr(path+".zoneId", err.Error())
	}
	out := map[string]any{"zoneId": zoneID}
	if rawTF, present := obj["trafficFilter"]; present && rawTF != nil {
		tf, err := parseTrafficFilter(rawTF, path+".trafficFilter", ipVersion, isSource)
		if err != nil {
			return nil, err
		}
		out["trafficFilter"] = tf
	}
	return out, nil
}

func parseTrafficFilter(raw any, path, ipVersion string, isSource bool) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	kind, err := decodeStrictString(obj["type"], path+".type")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "IP_ADDRESS":
		if err := rejectUnknownKeys(obj, allowKeys("type", "ipAddressFilter", "portFilter"), path); err != nil {
			return nil, err
		}
		ipf, err := parseIPAddressFilter(obj["ipAddressFilter"], path+".ipAddressFilter", ipVersion)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": ipf}
		if err := parseOptionalPortFilter(obj, out, path); err != nil {
			return nil, err
		}
		return out, nil
	case "NETWORK":
		if err := rejectUnknownKeys(obj, allowKeys("type", "networkFilter", "portFilter"), path); err != nil {
			return nil, err
		}
		nfObj, err := requireObject(obj["networkFilter"], path+".networkFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(nfObj, allowKeys("networkIds", "matchOpposite"), path+".networkFilter"); err != nil {
			return nil, err
		}
		netIDs, err := parseUniqueUUIDs(nfObj["networkIds"], path+".networkFilter.networkIds", unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(nfObj["matchOpposite"], path+".networkFilter.matchOpposite")
		if err != nil {
			return nil, err
		}
		out := map[string]any{
			"type":          "NETWORK",
			"networkFilter": map[string]any{"networkIds": netIDs, "matchOpposite": matchOpp},
		}
		if err := parseOptionalPortFilter(obj, out, path); err != nil {
			return nil, err
		}
		return out, nil
	case "MAC_ADDRESS":
		if !isSource {
			return nil, schemaErr(path+".type", "MAC_ADDRESS is supported only on source")
		}
		if err := rejectUnknownKeys(obj, allowKeys("type", "macAddressFilter", "portFilter"), path); err != nil {
			return nil, err
		}
		mfObj, err := requireObject(obj["macAddressFilter"], path+".macAddressFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(mfObj, allowKeys("macAddresses"), path+".macAddressFilter"); err != nil {
			return nil, err
		}
		macs, err := parseUniqueStrings(mfObj["macAddresses"], path+".macAddressFilter.macAddresses", unifi.MaxSelectorItems, parseCanonicalMAC)
		if err != nil {
			return nil, err
		}
		out := map[string]any{
			"type":             "MAC_ADDRESS",
			"macAddressFilter": map[string]any{"macAddresses": macs},
		}
		if err := parseOptionalPortFilter(obj, out, path); err != nil {
			return nil, err
		}
		return out, nil
	case "PORT":
		if err := rejectUnknownKeys(obj, allowKeys("type", "portFilter"), path); err != nil {
			return nil, err
		}
		pf, err := parsePortFilter(obj["portFilter"], path+".portFilter")
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "PORT", "portFilter": pf}, nil
	case "VPN_SERVER":
		if err := rejectUnknownKeys(obj, allowKeys("type", "vpnServerFilter", "portFilter"), path); err != nil {
			return nil, err
		}
		vfObj, err := requireObject(obj["vpnServerFilter"], path+".vpnServerFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(vfObj, allowKeys("vpnServerIds", "matchOpposite"), path+".vpnServerFilter"); err != nil {
			return nil, err
		}
		ids, err := parseUniqueUUIDs(vfObj["vpnServerIds"], path+".vpnServerFilter.vpnServerIds", unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(vfObj["matchOpposite"], path+".vpnServerFilter.matchOpposite")
		if err != nil {
			return nil, err
		}
		out := map[string]any{
			"type":            "VPN_SERVER",
			"vpnServerFilter": map[string]any{"vpnServerIds": ids, "matchOpposite": matchOpp},
		}
		if err := parseOptionalPortFilter(obj, out, path); err != nil {
			return nil, err
		}
		return out, nil
	case "IPV6_IID":
		if ipVersion == "IPV4" {
			return nil, schemaErr(path+".type", "IPV6_IID is not allowed for IPV4")
		}
		if err := rejectUnknownKeys(obj, allowKeys("type", "ipv6IidFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["ipv6IidFilter"], path+".ipv6IidFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("ipv6Iid", "matchOpposite"), path+".ipv6IidFilter"); err != nil {
			return nil, err
		}
		iid, err := parseIPv6IID(fObj["ipv6Iid"], path+".ipv6IidFilter.ipv6Iid")
		if err != nil {
			return nil, err
		}
		matchOpp, err := decodeStrictBool(fObj["matchOpposite"], path+".ipv6IidFilter.matchOpposite")
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"type":          "IPV6_IID",
			"ipv6IidFilter": map[string]any{"ipv6Iid": iid, "matchOpposite": matchOpp},
		}, nil
	case "REGION":
		if err := rejectUnknownKeys(obj, allowKeys("type", "regionFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["regionFilter"], path+".regionFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("regions", "matchOpposite"), path+".regionFilter"); err != nil {
			return nil, err
		}
		regions, err := parseUniqueStrings(fObj["regions"], path+".regionFilter.regions", unifi.MaxSelectorItems, func(item any, itemPath string) (string, error) {
			s, err := decodeStrictString(item, itemPath)
			if err != nil {
				return "", err
			}
			upper := strings.ToUpper(s)
			if !regionRegexp.MatchString(upper) {
				return "", schemaErr(itemPath, "must be a two-letter ISO-3166-1 alpha-2 code")
			}
			return upper, nil
		})
		if err != nil {
			return nil, err
		}
		fOut := map[string]any{"regions": regions}
		if err := parseOptionalMatchOpposite(fObj, fOut, path+".regionFilter"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "REGION", "regionFilter": fOut}, nil
	case "SITE_TO_SITE_VPN_TUNNEL":
		if err := rejectUnknownKeys(obj, allowKeys("type", "siteToSiteVpnTunnelFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["siteToSiteVpnTunnelFilter"], path+".siteToSiteVpnTunnelFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("siteToSiteVpnTunnelId", "siteToSiteVpnTunnelIds", "matchOpposite"), path+".siteToSiteVpnTunnelFilter"); err != nil {
			return nil, err
		}
		rawSingle, hasSingle := fObj["siteToSiteVpnTunnelId"]
		rawMany, hasMany := fObj["siteToSiteVpnTunnelIds"]
		hasSingleSet := hasSingle && rawSingle != nil
		hasManySet := hasMany && rawMany != nil
		if hasSingleSet == hasManySet {
			return nil, schemaErr(path+".siteToSiteVpnTunnelFilter", "requires exactly one of siteToSiteVpnTunnelId or siteToSiteVpnTunnelIds")
		}
		fOut := make(map[string]any)
		if hasSingleSet {
			s, err := decodeStrictString(rawSingle, path+".siteToSiteVpnTunnelFilter.siteToSiteVpnTunnelId")
			if err != nil {
				return nil, err
			}
			norm, err := ParseUUID(s)
			if err != nil {
				return nil, schemaErr(path+".siteToSiteVpnTunnelFilter.siteToSiteVpnTunnelId", err.Error())
			}
			fOut["siteToSiteVpnTunnelId"] = norm
		} else {
			ids, err := parseUniqueUUIDs(rawMany, path+".siteToSiteVpnTunnelFilter.siteToSiteVpnTunnelIds", unifi.MaxSelectorItems)
			if err != nil {
				return nil, err
			}
			fOut["siteToSiteVpnTunnelIds"] = ids
		}
		if err := parseOptionalMatchOpposite(fObj, fOut, path+".siteToSiteVpnTunnelFilter"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "SITE_TO_SITE_VPN_TUNNEL", "siteToSiteVpnTunnelFilter": fOut}, nil
	case "DOMAIN":
		if err := rejectUnknownKeys(obj, allowKeys("type", "domainFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["domainFilter"], path+".domainFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("type", "domains", "matchOpposite"), path+".domainFilter"); err != nil {
			return nil, err
		}
		fOut := make(map[string]any)
		if rawSubType, present := fObj["type"]; present && rawSubType != nil {
			st, err := decodeStrictString(rawSubType, path+".domainFilter.type")
			if err != nil {
				return nil, err
			}
			if st != "DOMAINS" {
				return nil, schemaErr(path+".domainFilter.type", "must be DOMAINS")
			}
			fOut["type"] = "DOMAINS"
		}
		domains, err := parseUniqueStrings(fObj["domains"], path+".domainFilter.domains", unifi.MaxSelectorItems, parseCanonicalDomain)
		if err != nil {
			return nil, err
		}
		fOut["domains"] = domains
		if err := parseOptionalMatchOpposite(fObj, fOut, path+".domainFilter"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "DOMAIN", "domainFilter": fOut}, nil
	case "APPLICATION":
		if err := rejectUnknownKeys(obj, allowKeys("type", "applicationFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["applicationFilter"], path+".applicationFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("applicationIds", "matchOpposite"), path+".applicationFilter"); err != nil {
			return nil, err
		}
		ids, err := parseUniquePositiveInts(fObj["applicationIds"], path+".applicationFilter.applicationIds", unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		fOut := map[string]any{"applicationIds": ids}
		if err := parseOptionalMatchOpposite(fObj, fOut, path+".applicationFilter"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "APPLICATION", "applicationFilter": fOut}, nil
	case "APPLICATION_CATEGORY":
		if err := rejectUnknownKeys(obj, allowKeys("type", "applicationCategoryFilter"), path); err != nil {
			return nil, err
		}
		fObj, err := requireObject(obj["applicationCategoryFilter"], path+".applicationCategoryFilter")
		if err != nil {
			return nil, err
		}
		if err := rejectUnknownKeys(fObj, allowKeys("applicationCategoryIds", "matchOpposite"), path+".applicationCategoryFilter"); err != nil {
			return nil, err
		}
		ids, err := parseUniquePositiveInts(fObj["applicationCategoryIds"], path+".applicationCategoryFilter.applicationCategoryIds", unifi.MaxSelectorItems)
		if err != nil {
			return nil, err
		}
		fOut := map[string]any{"applicationCategoryIds": ids}
		if err := parseOptionalMatchOpposite(fObj, fOut, path+".applicationCategoryFilter"); err != nil {
			return nil, err
		}
		return map[string]any{"type": "APPLICATION_CATEGORY", "applicationCategoryFilter": fOut}, nil
	default:
		return nil, schemaErr(path+".type", "unsupported traffic filter type")
	}
}

func parseTimeFilter(raw any, path string) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	if err := rejectUnknownKeys(obj, allowKeys("startTime", "stopTime"), path); err != nil {
		return nil, err
	}
	start, err := decodeStrictString(obj["startTime"], path+".startTime")
	if err != nil {
		return nil, err
	}
	if !timeRegexp.MatchString(start) {
		return nil, schemaErr(path+".startTime", "must use HH:MM 24-hour format")
	}
	stop, err := decodeStrictString(obj["stopTime"], path+".stopTime")
	if err != nil {
		return nil, err
	}
	if !timeRegexp.MatchString(stop) {
		return nil, schemaErr(path+".stopTime", "must use HH:MM 24-hour format")
	}
	return map[string]any{"startTime": start, "stopTime": stop}, nil
}

func parseSchedule(raw any) (map[string]any, error) {
	const path = "schedule"
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	mode, err := decodeStrictString(obj["mode"], path+".mode")
	if err != nil {
		return nil, err
	}
	switch mode {
	case "EVERY_DAY":
		if err := rejectUnknownKeys(obj, allowKeys("mode", "timeFilter"), path); err != nil {
			return nil, err
		}
		tf, err := parseTimeFilter(obj["timeFilter"], path+".timeFilter")
		if err != nil {
			return nil, err
		}
		return map[string]any{"mode": "EVERY_DAY", "timeFilter": tf}, nil
	case "EVERY_WEEK":
		if err := rejectUnknownKeys(obj, allowKeys("mode", "repeatOnDays", "timeFilter"), path); err != nil {
			return nil, err
		}
		days, err := parseUniqueEnum(obj["repeatOnDays"], path+".repeatOnDays", 7, allowedWeekdays)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"mode": "EVERY_WEEK", "repeatOnDays": days}
		if rawTF, present := obj["timeFilter"]; present && rawTF != nil {
			tf, err := parseTimeFilter(rawTF, path+".timeFilter")
			if err != nil {
				return nil, err
			}
			out["timeFilter"] = tf
		}
		return out, nil
	case "ONE_TIME_ONLY":
		if err := rejectUnknownKeys(obj, allowKeys("mode", "date", "timeFilter"), path); err != nil {
			return nil, err
		}
		date, err := parseISODate(obj["date"], path+".date")
		if err != nil {
			return nil, err
		}
		tf, err := parseTimeFilter(obj["timeFilter"], path+".timeFilter")
		if err != nil {
			return nil, err
		}
		return map[string]any{"mode": "ONE_TIME_ONLY", "date": date, "timeFilter": tf}, nil
	case "CUSTOM":
		if err := rejectUnknownKeys(obj, allowKeys("mode", "repeatOnDays", "startDate", "stopDate", "timeFilter"), path); err != nil {
			return nil, err
		}
		days, err := parseUniqueEnum(obj["repeatOnDays"], path+".repeatOnDays", 7, allowedWeekdays)
		if err != nil {
			return nil, err
		}
		startDate, err := parseISODate(obj["startDate"], path+".startDate")
		if err != nil {
			return nil, err
		}
		stopDate, err := parseISODate(obj["stopDate"], path+".stopDate")
		if err != nil {
			return nil, err
		}
		if startDate > stopDate {
			return nil, schemaErr(path, "schedule must not stop before it starts")
		}
		out := map[string]any{
			"mode":         "CUSTOM",
			"repeatOnDays": days,
			"startDate":    startDate,
			"stopDate":     stopDate,
		}
		if rawTF, present := obj["timeFilter"]; present && rawTF != nil {
			tf, err := parseTimeFilter(rawTF, path+".timeFilter")
			if err != nil {
				return nil, err
			}
			out["timeFilter"] = tf
		}
		return out, nil
	default:
		return nil, schemaErr(path+".mode", "unsupported schedule mode")
	}
}

// CanonicalPolicy validates a complete firewall policy write body (including v10.6+/v11.1
// selectors and nullable timeFilter on EVERY_WEEK/CUSTOM) and returns its canonical map.
// Integer fields are stored as Go int so CanonicalJSON emits exact integers without ".0".
func CanonicalPolicy(body map[string]any) (map[string]any, error) {
	if body == nil {
		return nil, schemaErr("", "policy body must be an object")
	}
	if err := rejectUnknownKeys(body, allowedPolicyFields, ""); err != nil {
		return nil, err
	}
	name, err := parseName(body["name"], "name")
	if err != nil {
		return nil, err
	}
	enabled, err := decodeStrictBool(body["enabled"], "enabled")
	if err != nil {
		return nil, err
	}
	logging, err := decodeStrictBool(body["loggingEnabled"], "loggingEnabled")
	if err != nil {
		return nil, err
	}
	action, err := parseAction(body["action"])
	if err != nil {
		return nil, err
	}
	ipScope, ipVersion, err := parseIPProtocolScope(body["ipProtocolScope"])
	if err != nil {
		return nil, err
	}
	source, err := parseSide(body["source"], "source", ipVersion, true)
	if err != nil {
		return nil, err
	}
	destination, err := parseSide(body["destination"], "destination", ipVersion, false)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"name":            name,
		"enabled":         enabled,
		"loggingEnabled":  logging,
		"action":          action,
		"source":          source,
		"destination":     destination,
		"ipProtocolScope": ipScope,
	}
	if desc, ok, err := parseOptionalDescription(body["description"], "description"); err != nil {
		return nil, err
	} else if ok {
		out["description"] = desc
	}
	if rawRF, present := body["reportFlowEnabled"]; present && rawRF != nil {
		rf, err := decodeStrictBool(rawRF, "reportFlowEnabled")
		if err != nil {
			return nil, err
		}
		out["reportFlowEnabled"] = rf
	}
	if rawCS, present := body["connectionStateFilter"]; present && rawCS != nil {
		cs, err := parseUniqueEnum(rawCS, "connectionStateFilter", 4, allowedConnStates)
		if err != nil {
			return nil, err
		}
		out["connectionStateFilter"] = cs
	}
	if rawIPSec, present := body["ipsecFilter"]; present && rawIPSec != nil {
		ipsec, err := decodeStrictString(rawIPSec, "ipsecFilter")
		if err != nil {
			return nil, err
		}
		if _, ok := allowedIpsecFilters[ipsec]; !ok {
			return nil, schemaErr("ipsecFilter", "unsupported ipsec filter")
		}
		out["ipsecFilter"] = ipsec
	}
	if rawSched, present := body["schedule"]; present && rawSched != nil {
		sched, err := parseSchedule(rawSched)
		if err != nil {
			return nil, err
		}
		out["schedule"] = sched
	}
	return out, nil
}

// CreateRuleBody validates policy creation fields, refusing caller-supplied enabled,
// and forces enabled=false in the returned canonical body.
func CreateRuleBody(fields map[string]any) (map[string]any, error) {
	if fields == nil {
		return nil, schemaErr("", "rule fields must be an object")
	}
	if _, hasEnabled := fields["enabled"]; hasEnabled {
		return nil, schemaErr("enabled", "cannot be specified on create")
	}
	copied := maps.Clone(fields)
	copied["enabled"] = false
	return CanonicalPolicy(copied)
}

// ApplyEdit applies an EditRule-shaped patch onto before and validates the resulting policy.
func ApplyEdit(before, edit map[string]any) (map[string]any, error) {
	if before == nil {
		return nil, schemaErr("", "current rule must be an object")
	}
	if edit == nil {
		return nil, schemaErr("", "edit must be an object")
	}
	if err := rejectUnknownKeys(edit, allowedEditFields, ""); err != nil {
		return nil, err
	}
	clearSet := make(map[string]struct{})
	if rawClear, present := edit["clear"]; present && rawClear != nil {
		clearItems, err := requireSlice(rawClear, "clear", 0, len(allowedClearFields))
		if err != nil {
			return nil, err
		}
		for i, item := range clearItems {
			itemPath := joinPath("clear", strconv.Itoa(i))
			name, err := decodeStrictString(item, itemPath)
			if err != nil {
				return nil, err
			}
			if _, ok := allowedClearFields[name]; !ok {
				return nil, schemaErr(itemPath, "field cannot be cleared")
			}
			if _, dup := clearSet[name]; dup {
				return nil, schemaErr("clear", "names a field more than once")
			}
			clearSet[name] = struct{}{}
		}
	}
	hasReplacement := false
	for k, v := range edit {
		if k == "clear" || v == nil {
			continue
		}
		hasReplacement = true
		if _, cleared := clearSet[k]; cleared {
			return nil, schemaErr(k, "cannot be both replaced and cleared")
		}
	}
	if len(clearSet) == 0 && !hasReplacement {
		return nil, schemaErr("", "an edit must replace or clear at least one field")
	}
	merged := maps.Clone(before)
	for k, v := range edit {
		if v == nil || k == "clear" || k == "sourceTrafficFilter" || k == "destinationTrafficFilter" {
			continue
		}
		merged[k] = v
	}
	for _, pair := range [][2]string{
		{"source", "sourceTrafficFilter"},
		{"destination", "destinationTrafficFilter"},
	} {
		sideKey, filterKey := pair[0], pair[1]
		side := make(map[string]any)
		if existing, ok := merged[sideKey].(map[string]any); ok {
			maps.Copy(side, existing)
		}
		if rep, present := edit[filterKey]; present && rep != nil {
			side["trafficFilter"] = rep
		}
		if _, cleared := clearSet[filterKey]; cleared {
			delete(side, "trafficFilter")
		}
		merged[sideKey] = side
	}
	for name := range clearSet {
		if name == "sourceTrafficFilter" || name == "destinationTrafficFilter" {
			continue
		}
		delete(merged, name)
	}
	return CanonicalPolicy(merged)
}

// ListReferences returns ("ip" | "port", listID) for each traffic matching list
// referenced by a validated policy body.
func ListReferences(body map[string]any) ([]ListReference, error) {
	canonical, err := CanonicalPolicy(body)
	if err != nil {
		return nil, err
	}
	refs := make([]ListReference, 0)
	for _, sideKey := range []string{"source", "destination"} {
		side, _ := canonical[sideKey].(map[string]any)
		tf, _ := side["trafficFilter"].(map[string]any)
		if tf == nil {
			continue
		}
		for _, pair := range [][2]string{
			{"ip", "ipAddressFilter"},
			{"port", "portFilter"},
		} {
			selector, _ := tf[pair[1]].(map[string]any)
			if selector != nil && selector["type"] == "TRAFFIC_MATCHING_LIST" {
				if id, ok := selector["trafficMatchingListId"].(string); ok {
					refs = append(refs, ListReference{Kind: pair[0], ListID: id})
				}
			}
		}
	}
	return refs, nil
}

// Normalized returns a copy of value with canonical spellings, omitted null timeFilter,
// exact whole float64 values (excluding -0.0) normalized to int64 so controller JSON decoded
// via encoding/json/v2 matches canonical integer fields, and only set-like unordered arrays
// sorted by their CanonicalJSON bytes.
// Ordering arrays (beforeSystemDefined, afterSystemDefined) preserve exact positions.
func Normalized(value any) any {
	switch tv := value.(type) {
	case float64:
		const maxExactInt = 9007199254740992 // 2^53
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) && math.Trunc(tv) == tv &&
			tv >= -maxExactInt && tv <= maxExactInt && !(tv == 0 && math.Signbit(tv)) {
			return int64(tv)
		}
		return tv
	case []any:
		out := make([]any, len(tv))
		for i, member := range tv {
			out[i] = Normalized(member)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, member := range tv {
			if k == "timeFilter" && member == nil {
				continue
			}
			out[k] = Normalized(member)
		}
		normalizeObjectSpellings(out)
		for key := range unorderedArrayKeys {
			if arr, ok := out[key].([]any); ok {
				out[key] = sortByCanonical(arr)
			}
		}
		return out
	default:
		return value
	}
}

// EqualNormalized compares two values after Normalized and CanonicalJSON encoding.
func EqualNormalized(a, b any) (bool, error) {
	na := Normalized(a)
	nb := Normalized(b)
	ca, err := CanonicalJSON(na)
	if err != nil {
		return false, err
	}
	cb, err := CanonicalJSON(nb)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ca, cb), nil
}

func normalizeObjectSpellings(obj map[string]any) {
	if kind, ok := obj["type"].(string); ok {
		switch kind {
		case "IP_ADDRESS":
			if s, ok := obj["value"].(string); ok {
				if _, norm, err := parseCanonicalIP(s, ""); err == nil {
					obj["value"] = norm
				}
			}
		case "SUBNET":
			if s, ok := obj["value"].(string); ok {
				if _, norm, err := parseCanonicalSubnet(s, ""); err == nil {
					obj["value"] = norm
				}
			}
		case "IP_ADDRESS_RANGE":
			for _, field := range []string{"start", "stop"} {
				if s, ok := obj[field].(string); ok {
					if _, norm, err := parseCanonicalIP(s, ""); err == nil {
						obj[field] = norm
					}
				}
			}
		}
	}
	if macs, ok := obj["macAddresses"].([]any); ok {
		for i, m := range macs {
			if s, ok := m.(string); ok {
				macs[i] = strings.ToLower(s)
			}
		}
	}
	if s, ok := obj["ipv6Iid"].(string); ok {
		if norm, err := parseIPv6IID(s, ""); err == nil {
			obj["ipv6Iid"] = norm
		}
	}
	if domains, ok := obj["domains"].([]any); ok {
		for i, d := range domains {
			if s, ok := d.(string); ok {
				domains[i] = strings.ToLower(s)
			}
		}
	}
	if regions, ok := obj["regions"].([]any); ok {
		for i, r := range regions {
			if s, ok := r.(string); ok {
				regions[i] = strings.ToUpper(s)
			}
		}
	}
	if s, ok := obj["siteToSiteVpnTunnelId"].(string); ok {
		if norm, err := ParseUUID(s); err == nil {
			obj["siteToSiteVpnTunnelId"] = norm
		}
	}
	if ids, ok := obj["siteToSiteVpnTunnelIds"].([]any); ok {
		for i, id := range ids {
			if s, ok := id.(string); ok {
				if norm, err := ParseUUID(s); err == nil {
					ids[i] = norm
				}
			}
		}
	}
}

func sortByCanonical(items []any) []any {
	type keyed struct {
		val any
		key []byte
	}
	entries := make([]keyed, len(items))
	for i, item := range items {
		k, err := CanonicalJSON(item)
		if err != nil {
			k = fmt.Appendf(nil, "%v", item)
		}
		entries[i] = keyed{val: item, key: k}
	}
	slices.SortStableFunc(entries, func(a, b keyed) int {
		return bytes.Compare(a.key, b.key)
	})
	out := make([]any, len(entries))
	for i, e := range entries {
		out[i] = e.val
	}
	return out
}
