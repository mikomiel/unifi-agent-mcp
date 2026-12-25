// Package broker implements the mTLS client and Ed25519 grant verifier for privilege-broker.
package broker

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	// GrantSchema identifies the signed privilege-broker approval grant format.
	GrantSchema = "unifi-firewall-approval.v1"
	// MaxGrantTTLSeconds is the maximum allowed lifetime of an approval grant.
	MaxGrantTTLSeconds = 90
)

var allowedGrantKeys = map[string]struct{}{
	"schema":          {},
	"request_id":      {},
	"proposal_digest": {},
	"executor":        {},
	"issued_at":       {},
	"expires_at":      {},
}

func grantRefused() error {
	return unifi.NewError(unifi.CodeGrantRefused, "the execution authorization is invalid or stale")
}

// ParseOpenSSHEd25519PublicKey parses a single-line OpenSSH ssh-ed25519 public key (RFC 8709)
// using only the Go standard library. Multi-key files, other key types, and trailing wire bytes
// are rejected without echoing key contents.
func ParseOpenSSHEd25519PublicKey(data []byte) (ed25519.PublicKey, error) {
	lines := strings.Split(string(data), "\n")
	var keyLine string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if keyLine != "" {
			return nil, errors.New("expected exactly one ssh-ed25519 public key")
		}
		keyLine = trimmed
	}
	if keyLine == "" {
		return nil, errors.New("ssh-ed25519 public key is empty")
	}
	fields := strings.Fields(keyLine)
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return nil, errors.New("expected ssh-ed25519 public key")
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return nil, errors.New("ssh-ed25519 public key encoding is invalid")
	}
	keyType, rest, ok := readSSHString(wire)
	if !ok || string(keyType) != "ssh-ed25519" {
		return nil, errors.New("ssh-ed25519 wire key type is invalid")
	}
	rawKey, rest, ok := readSSHString(rest)
	if !ok || len(rawKey) != ed25519.PublicKeySize || len(rest) != 0 {
		return nil, errors.New("ssh-ed25519 wire key payload is invalid")
	}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, rawKey)
	return pub, nil
}

func readSSHString(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, false
	}
	end := 4 + int(n)
	return b[4:end], b[end:], true
}

// VerifyClaim validates a broker claim response's grant schema, Ed25519 signature over canonical
// grant JSON, proposal SHA-256 digest binding, request/executor identity, TTL window (<= 90s),
// and strict proposal structure. On success it returns the validated Proposal and expires_at.
func VerifyClaim(raw map[string]any, requestID, identity string, pub ed25519.PublicKey, now func() time.Time) (*policy.Proposal, int64, error) {
	normReqID, err := policy.ParseUUID(requestID)
	if err != nil || identity == "" || len(pub) != ed25519.PublicKeySize || raw == nil {
		return nil, 0, grantRefused()
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	grantObj, ok := raw["grant"].(map[string]any)
	if !ok || grantObj == nil || len(grantObj) != len(allowedGrantKeys) {
		return nil, 0, grantRefused()
	}
	for k, v := range grantObj {
		if _, allowed := allowedGrantKeys[k]; !allowed || v == nil {
			return nil, 0, grantRefused()
		}
	}
	schema, ok := grantObj["schema"].(string)
	if !ok || schema != GrantSchema {
		return nil, 0, grantRefused()
	}
	grantReqID, ok := grantObj["request_id"].(string)
	if !ok || grantReqID != normReqID {
		return nil, 0, grantRefused()
	}
	grantExec, ok := grantObj["executor"].(string)
	if !ok || grantExec != identity {
		return nil, 0, grantRefused()
	}
	grantDigest, ok := grantObj["proposal_digest"].(string)
	if !ok || len(grantDigest) != 64 {
		return nil, 0, grantRefused()
	}
	issuedAt, ok := strictInt64(grantObj["issued_at"])
	if !ok {
		return nil, 0, grantRefused()
	}
	expiresAt, ok := strictInt64(grantObj["expires_at"])
	if !ok {
		return nil, 0, grantRefused()
	}
	sigText, ok := raw["signature"].(string)
	if !ok || sigText == "" || strings.ContainsAny(sigText, " \t\r\n") {
		return nil, 0, grantRefused()
	}
	var sig []byte
	if strings.ContainsRune(sigText, '=') {
		sig, err = base64.URLEncoding.Strict().DecodeString(sigText)
	} else {
		sig, err = base64.RawURLEncoding.Strict().DecodeString(sigText)
	}
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, 0, grantRefused()
	}
	grantCanonical, err := policy.CanonicalJSON(grantObj)
	if err != nil || !ed25519.Verify(pub, grantCanonical, sig) {
		return nil, 0, grantRefused()
	}
	proposal, ok := raw["proposal"].(map[string]any)
	if !ok || proposal == nil {
		return nil, 0, grantRefused()
	}
	digest, err := policy.ProposalDigest(proposal)
	if err != nil || subtle.ConstantTimeCompare([]byte(grantDigest), []byte(digest)) != 1 {
		return nil, 0, grantRefused()
	}
	nowUnix := now().UTC().Unix()
	if issuedAt < 0 || expiresAt <= issuedAt || expiresAt-issuedAt > MaxGrantTTLSeconds {
		return nil, 0, grantRefused()
	}
	if nowUnix < issuedAt || nowUnix >= expiresAt {
		return nil, 0, grantRefused()
	}
	parsed, err := policy.ParseProposal(proposal)
	if err != nil {
		return nil, 0, grantRefused()
	}
	return parsed, expiresAt, nil
}

func strictInt64(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int8:
		return int64(tv), true
	case int16:
		return int64(tv), true
	case int32:
		return int64(tv), true
	case int64:
		return tv, true
	case uint:
		if uint64(tv) > math.MaxInt64 {
			return 0, false
		}
		return int64(tv), true
	case uint8:
		return int64(tv), true
	case uint16:
		return int64(tv), true
	case uint32:
		return int64(tv), true
	case uint64:
		if tv > math.MaxInt64 {
			return 0, false
		}
		return int64(tv), true
	default:
		return 0, false
	}
}
