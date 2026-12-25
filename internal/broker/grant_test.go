package broker_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const testReqID = "a1111111-1111-4111-8111-11111111111a"

func encodeOpenSSHEd25519(pub ed25519.PublicKey, comment string) []byte {
	var wire []byte
	wire = appendSSHString(wire, []byte("ssh-ed25519"))
	wire = appendSSHString(wire, pub)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire)
	if comment != "" {
		line += " " + comment
	}
	return []byte(line + "\n")
}

func appendSSHString(dst, s []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func signClaim(t *testing.T, priv ed25519.PrivateKey, reqID, executor string, proposal map[string]any, issuedAt, expiresAt int64, padded bool) map[string]any {
	t.Helper()
	digest, err := policy.ProposalDigest(proposal)
	if err != nil {
		t.Fatal(err)
	}
	grant := map[string]any{
		"schema":          broker.GrantSchema,
		"request_id":      reqID,
		"proposal_digest": digest,
		"executor":        executor,
		"issued_at":       issuedAt,
		"expires_at":      expiresAt,
	}
	grantBytes, err := policy.CanonicalJSON(grant)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, grantBytes)
	sigEnc := base64.RawURLEncoding.EncodeToString(sig)
	if padded {
		sigEnc = base64.URLEncoding.EncodeToString(sig)
	}
	return map[string]any{
		"grant":     grant,
		"signature": sigEnc,
		"proposal":  proposal,
	}
}

func TestParseOpenSSHEd25519PublicKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := broker.ParseOpenSSHEd25519PublicKey(encodeOpenSSHEd25519(pub, "broker@example.test"))
	if err != nil || !pub.Equal(got) {
		t.Fatalf("ParseOpenSSHEd25519PublicKey = (%x, %v), want %x", got, err, pub)
	}

	var trailingWire []byte
	trailingWire = appendSSHString(trailingWire, []byte("ssh-ed25519"))
	trailingWire = appendSSHString(trailingWire, pub)
	trailingWire = append(trailingWire, 0x00)

	var wrongWireType []byte
	wrongWireType = appendSSHString(wrongWireType, []byte("ssh-rsa"))
	wrongWireType = appendSSHString(wrongWireType, pub)

	bad := []struct {
		name string
		data []byte
	}{
		{"empty", []byte("  \n")},
		{"multi key", append(encodeOpenSSHEd25519(pub, "k1"), encodeOpenSSHEd25519(pub, "k2")...)},
		{"non ed25519 outer", []byte("ssh-rsa AAAAB3NzaC1yc2E=\n")},
		{"wrong wire type", []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(wrongWireType))},
		{"trailing wire bytes", []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(trailingWire))},
		{"bad base64", []byte("ssh-ed25519 !!!notbase64!!!")},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := broker.ParseOpenSSHEd25519PublicKey(tc.data); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestVerifyClaimMatrix(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1_760_000_000, 0).UTC()
	nowFn := func() time.Time { return fixedNow }
	proposal := map[string]any{
		"operation": "traffic_list_create",
		"site_id":   "11111111-1111-4111-8111-111111111111",
		"list_id":   nil,
		"before":    nil,
		"after": map[string]any{
			"name":  "HTTPS",
			"type":  "PORTS",
			"items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443}},
		},
		"reason": "Create synthetic HTTPS list",
	}

	// Both unpadded and padded base64url signatures succeed.
	for _, padded := range []bool{false, true} {
		claim := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, padded)
		gotProp, exp, err := broker.VerifyClaim(claim, strings.ToUpper(testReqID), "exec-1", pub, nowFn)
		if err != nil || exp != fixedNow.Unix()+60 || gotProp.Operation != policy.OpTrafficListCreate {
			t.Fatalf("padded=%v: VerifyClaim = (%+v, %d, %v)", padded, gotProp, exp, err)
		}
	}

	corruptClaim := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)
	corruptSig := []byte(corruptClaim["signature"].(string))
	if corruptSig[0] == 'A' {
		corruptSig[0] = 'B'
	} else {
		corruptSig[0] = 'A'
	}
	corruptClaim["signature"] = string(corruptSig)

	tamperedDigest := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)
	tamperedDigest["proposal"] = map[string]any{"operation": "delete"}

	unknownField := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)
	unknownField["grant"].(map[string]any)["extra"] = true

	floatTS := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)
	floatTS["grant"].(map[string]any)["issued_at"] = float64(fixedNow.Unix() - 5)

	tests := []struct {
		name  string
		claim map[string]any
	}{
		{"corrupt sig", corruptClaim},
		{"wrong key", signClaim(t, otherPriv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)},
		{"digest mismatch", tamperedDigest},
		{"wrong executor", signClaim(t, priv, testReqID, "exec-2", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)},
		{"expired", signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-120, fixedNow.Unix()-60, false)},
		{"future issued_at", signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()+10, fixedNow.Unix()+60, false)},
		{"ttl over 90s", signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-1, fixedNow.Unix()+90, false)},
		{"ttl zero", signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix(), fixedNow.Unix(), false)},
		{"unknown grant field", unknownField},
		{"float timestamp", floatTS},
		{"signed unknown operation", signClaim(t, priv, testReqID, "exec-1", map[string]any{"operation": "unadopt_device"}, fixedNow.Unix()-5, fixedNow.Unix()+60, false)},
		{"signed extra proposal field", signClaim(t, priv, testReqID, "exec-1", map[string]any{
			"operation": "traffic_list_create",
			"site_id":   "11111111-1111-4111-8111-111111111111",
			"list_id":   nil,
			"before":    nil,
			"after":     map[string]any{"name": "HTTPS", "type": "PORTS", "items": []any{}},
			"reason":    "Create list",
			"extra":     true,
		}, fixedNow.Unix()-5, fixedNow.Unix()+60, false)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := broker.VerifyClaim(tc.claim, testReqID, "exec-1", pub, nowFn); unifi.CodeOf(err) != unifi.CodeGrantRefused {
				t.Fatalf("%s: err = %v, want %s", tc.name, err, unifi.CodeGrantRefused)
			}
		})
	}
}

func FuzzParseOpenSSHEd25519PublicKey(f *testing.F) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add(encodeOpenSSHEd25519(pub, "fuzz"))
	f.Add([]byte("ssh-ed25519 invalid"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = broker.ParseOpenSSHEd25519PublicKey(data)
	})
}

func FuzzVerifyClaim(f *testing.F) {
	f.Add([]byte(`{"grant":{},"signature":"","proposal":{}}`))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	fixedNow := func() time.Time { return time.Unix(1_760_000_000, 0).UTC() }
	f.Fuzz(func(_ *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			return
		}
		_, _, _ = broker.VerifyClaim(obj, testReqID, "exec-1", pub, fixedNow)
	})
}
