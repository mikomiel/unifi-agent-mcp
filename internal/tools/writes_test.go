package tools_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	stdjson "encoding/json"
	json "encoding/json/v2"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	testOtherSite = "00000000-0000-4000-8000-000000000002"
	testOtherZone = "00000000-0000-4000-8000-000000000012"
	testPol2      = "00000000-0000-4000-8000-000000000102"
	testPolSys    = "00000000-0000-4000-8000-000000000103"
	testPolDef    = "00000000-0000-4000-8000-000000000104"
	testPolNew    = "00000000-0000-4000-8000-000000000109"
	testListNew   = "00000000-0000-4000-8000-000000000209"
	testReq1      = "00000000-0000-4000-8000-000000000301"
	testCanary    = "CANARY_WRITE_SECRET_MARKER"
)

var fixedAuditTime = time.Date(2026, 5, 1, 12, 34, 56, 0, time.UTC)

type fakeWriteCall struct {
	method string
	path   string
}

type fakeControllerAPI struct {
	mu             sync.Mutex
	policies       map[string]map[string]any
	lists          map[string]map[string]any
	orders         map[string]policy.RuleOrder
	writes         []fakeWriteCall
	ignoreWrite    bool
	lostWriteErr   error
	scanIncomplete bool
	failGetErr     error
}

func orderKey(siteID, srcZone, dstZone string) string {
	return siteID + "|" + srcZone + "|" + dstZone
}

func newFakeControllerAPI() *fakeControllerAPI {
	return &fakeControllerAPI{
		policies: map[string]map[string]any{
			testPol1:   makeRule(testPol1, "Rule One", "USER_DEFINED", 10000, testSrcZone, testDstZone),
			testPol2:   makeRule(testPol2, "Rule Two", "USER_DEFINED", 10001, testSrcZone, testDstZone),
			testPolSys: makeRule(testPolSys, "System Rule", "SYSTEM_DEFINED", 100, testSrcZone, testDstZone),
			testPolDef: makeRule(testPolDef, "Default Rule", "USER_DEFINED", firewall.DefaultRuleIndex, testSrcZone, testDstZone),
		},
		lists: map[string]map[string]any{
			testList1: {
				"id":    testList1,
				"name":  "LabAddrs",
				"type":  "IPV4_ADDRESSES",
				"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.10"}},
			},
			testList2: {
				"id":    testList2,
				"name":  "UnusedPorts",
				"type":  "PORTS",
				"items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}},
			},
		},
		orders: map[string]policy.RuleOrder{
			orderKey(testSite, testSrcZone, testDstZone): {
				BeforeSystemDefined: []string{},
				AfterSystemDefined:  []string{testPol1, testPol2},
			},
		},
	}
}

func makeRule(id, name, origin string, index int64, srcZone, dstZone string) map[string]any {
	return map[string]any{
		"id":              id,
		"name":            name,
		"enabled":         true,
		"index":           index,
		"metadata":        map[string]any{"origin": origin, "configurable": true},
		"action":          map[string]any{"type": "ALLOW", "allowReturnTraffic": true},
		"source":          map[string]any{"zoneId": srcZone},
		"destination":     map[string]any{"zoneId": dstZone},
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
		"loggingEnabled":  false,
		"description":     "initial",
	}
}

func newCreateRuleInput(srcZone, dstZone, name string) map[string]any {
	return map[string]any{
		"action":          map[string]any{"allowReturnTraffic": true, "type": "ALLOW"},
		"destination":     map[string]any{"zoneId": dstZone},
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
		"loggingEnabled":  false,
		"name":            name,
		"source":          map[string]any{"zoneId": srcZone},
	}
}

func cloneJSONMap(src map[string]any) map[string]any {
	raw, err := json.Marshal(src)
	if err != nil {
		panic(err)
	}
	out, err := policy.DecodeStrictObject(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func parseSiteResource(path string) (siteID, rest string, ok bool) {
	if !strings.HasPrefix(path, "/v1/sites/") {
		return "", "", false
	}
	trimmed := strings.TrimPrefix(path, "/v1/sites/")
	site, rem, found := strings.Cut(trimmed, "/")
	if !found || site == "" {
		return "", "", false
	}
	return site, "/" + rem, true
}

func ruleOrderMap(o policy.RuleOrder) map[string]any {
	before := make([]any, len(o.BeforeSystemDefined))
	for i, id := range o.BeforeSystemDefined {
		before[i] = id
	}
	after := make([]any, len(o.AfterSystemDefined))
	for i, id := range o.AfterSystemDefined {
		after[i] = id
	}
	return map[string]any{
		"beforeSystemDefined": before,
		"afterSystemDefined":  after,
	}
}

func anySliceToStrings(raw any) []string {
	items, _ := raw.([]any)
	out := make([]string, len(items))
	for i, v := range items {
		out[i], _ = v.(string)
	}
	return out
}

func (f *fakeControllerAPI) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return f.Request(ctx, http.MethodGet, path, query, nil)
}

func (f *fakeControllerAPI) Request(_ context.Context, method, path string, query url.Values, body any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	siteID, rest, ok := parseSiteResource(path)
	if !ok {
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
	}

	if method == http.MethodGet {
		if f.failGetErr != nil {
			return nil, f.failGetErr
		}
		switch {
		case rest == "/firewall/policies/ordering":
			key := orderKey(siteID, query.Get("sourceFirewallZoneId"), query.Get("destinationFirewallZoneId"))
			ord, exists := f.orders[key]
			if !exists {
				ord = policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{}}
			}
			return map[string]any{"orderedFirewallPolicyIds": ruleOrderMap(ord)}, nil
		case rest == "/firewall/policies":
			if f.scanIncomplete {
				return map[string]any{"data": []any{}}, nil
			}
			items := make([]any, 0, len(f.policies))
			for _, p := range f.policies {
				items = append(items, cloneJSONMap(p))
			}
			return map[string]any{"data": items, "totalCount": int64(len(items)), "offset": int64(0), "limit": int64(200)}, nil
		case strings.HasPrefix(rest, "/firewall/policies/"):
			id := strings.TrimPrefix(rest, "/firewall/policies/")
			p, exists := f.policies[id]
			if !exists {
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
			}
			return cloneJSONMap(p), nil
		case strings.HasPrefix(rest, "/traffic-matching-lists/"):
			id := strings.TrimPrefix(rest, "/traffic-matching-lists/")
			l, exists := f.lists[id]
			if !exists {
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
			}
			return cloneJSONMap(l), nil
		default:
			return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
		}
	}

	f.writes = append(f.writes, fakeWriteCall{method: method, path: path})
	if f.ignoreWrite {
		if f.lostWriteErr != nil {
			return nil, f.lostWriteErr
		}
		return map[string]any{"id": testPolNew}, nil
	}

	var resp map[string]any
	switch {
	case method == http.MethodPost && rest == "/firewall/policies":
		rec := cloneJSONMap(body.(map[string]any))
		rec["id"] = testPolNew
		rec["index"] = int64(10002)
		rec["metadata"] = map[string]any{"origin": "USER_DEFINED", "configurable": true}
		f.policies[testPolNew] = rec
		src := rec["source"].(map[string]any)["zoneId"].(string)
		dst := rec["destination"].(map[string]any)["zoneId"].(string)
		key := orderKey(siteID, src, dst)
		ord := f.orders[key]
		ord.AfterSystemDefined = append(ord.AfterSystemDefined, testPolNew)
		f.orders[key] = ord
		resp = cloneJSONMap(rec)
	case method == http.MethodPut && rest == "/firewall/policies/ordering":
		key := orderKey(siteID, query.Get("sourceFirewallZoneId"), query.Get("destinationFirewallZoneId"))
		ordMap := body.(map[string]any)["orderedFirewallPolicyIds"].(map[string]any)
		f.orders[key] = policy.RuleOrder{
			BeforeSystemDefined: anySliceToStrings(ordMap["beforeSystemDefined"]),
			AfterSystemDefined:  anySliceToStrings(ordMap["afterSystemDefined"]),
		}
		resp = map[string]any{"orderedFirewallPolicyIds": ordMap}
	case method == http.MethodPut && strings.HasPrefix(rest, "/firewall/policies/"):
		id := strings.TrimPrefix(rest, "/firewall/policies/")
		rec := cloneJSONMap(body.(map[string]any))
		rec["id"] = id
		rec["index"] = f.policies[id]["index"]
		rec["metadata"] = f.policies[id]["metadata"]
		f.policies[id] = rec
		resp = cloneJSONMap(rec)
	case method == http.MethodDelete && strings.HasPrefix(rest, "/firewall/policies/"):
		id := strings.TrimPrefix(rest, "/firewall/policies/")
		p := f.policies[id]
		if p != nil {
			src := p["source"].(map[string]any)["zoneId"].(string)
			dst := p["destination"].(map[string]any)["zoneId"].(string)
			key := orderKey(siteID, src, dst)
			f.orders[key] = f.orders[key].Without(id)
		}
		delete(f.policies, id)
		resp = map[string]any{}
	case method == http.MethodPost && rest == "/traffic-matching-lists":
		rec := cloneJSONMap(body.(map[string]any))
		rec["id"] = testListNew
		f.lists[testListNew] = rec
		resp = cloneJSONMap(rec)
	case method == http.MethodPut && strings.HasPrefix(rest, "/traffic-matching-lists/"):
		id := strings.TrimPrefix(rest, "/traffic-matching-lists/")
		rec := cloneJSONMap(body.(map[string]any))
		rec["id"] = id
		f.lists[id] = rec
		resp = cloneJSONMap(rec)
	case method == http.MethodDelete && strings.HasPrefix(rest, "/traffic-matching-lists/"):
		id := strings.TrimPrefix(rest, "/traffic-matching-lists/")
		delete(f.lists, id)
		resp = map[string]any{}
	default:
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "unsupported"}
	}
	if f.lostWriteErr != nil {
		return nil, f.lostWriteErr
	}
	return resp, nil
}

func (f *fakeControllerAPI) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

func newTestScope(allowReorder bool, protected []string) *policy.PolicyScope {
	prot := make(map[string]struct{}, len(protected))
	for _, id := range protected {
		prot[id] = struct{}{}
	}
	return &policy.PolicyScope{
		Targets: []policy.RuleTarget{
			{SiteID: testSite, SourceZone: testSrcZone, DestinationZone: testDstZone},
		},
		ProtectedPolicyIDs:    prot,
		AllowReorder:          allowReorder,
		TrafficListSites:      []string{testSite},
		TrafficListExceptions: map[string]map[string]struct{}{},
	}
}

func newMTLSBroker(t *testing.T, handler http.Handler) *broker.Client {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "broker-ca.example.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	issue := func(serial int64, cn string, eku x509.ExtKeyUsage, ips []net.IP, dns []string) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
			DNSNames:     dns,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tc, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return tc
	}

	serverCert := issue(2, "127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	clientCert := issue(3, "client.example.test", x509.ExtKeyUsageClientAuth, nil, nil)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client, err := broker.NewClient(broker.Config{
		BaseURL:    srv.URL,
		ClientCert: clientCert,
		RootCAs:    pool,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func connectServer(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := t.Context()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.0-test"}, nil)
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})
	return clientSession
}

func callRaw(t *testing.T, session *mcp.ClientSession, name string, rawArgs string) *mcp.CallToolResult {
	t.Helper()
	var args map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		t.Fatalf("unmarshal test args: %v", err)
	}
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) returned transport error: %v", name, err)
	}
	return res
}

func callJSON(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) returned transport error: %v", name, err)
	}
	return res
}

func assertAnnotations(t *testing.T, name string, ann *mcp.ToolAnnotations, wantReadOnly, wantDestructive, wantIdempotent bool) {
	t.Helper()
	if ann == nil {
		t.Fatalf("tool %s has nil annotations", name)
	}
	if ann.ReadOnlyHint != wantReadOnly {
		t.Errorf("tool %s ReadOnlyHint = %v, want %v", name, ann.ReadOnlyHint, wantReadOnly)
	}
	if ann.DestructiveHint == nil || *ann.DestructiveHint != wantDestructive {
		t.Errorf("tool %s DestructiveHint = %v, want %v", name, ann.DestructiveHint, wantDestructive)
	}
	if ann.IdempotentHint != wantIdempotent {
		t.Errorf("tool %s IdempotentHint = %v, want %v", name, ann.IdempotentHint, wantIdempotent)
	}
	if ann.OpenWorldHint == nil || !*ann.OpenWorldHint {
		t.Errorf("tool %s OpenWorldHint = %v, want true", name, ann.OpenWorldHint)
	}
}

func assertSchemaClosed(t *testing.T, name string, inputSchema any) {
	t.Helper()
	schema, ok := inputSchema.(map[string]any)
	if !ok {
		t.Fatalf("tool %s InputSchema type = %T, want map[string]any", name, inputSchema)
	}
	if schema["type"] != "object" {
		t.Errorf("tool %s InputSchema.type = %v, want object", name, schema["type"])
	}
	if schema["additionalProperties"] != false {
		t.Errorf("tool %s InputSchema.additionalProperties = %v, want false", name, schema["additionalProperties"])
	}
}

func assertNoForbiddenTools(t *testing.T, names []string) {
	t.Helper()
	for _, name := range names {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "vlan") && strings.Contains(lower, "delete") {
			t.Errorf("forbidden VLAN delete tool exposed: %s", name)
		}
		if strings.Contains(lower, "network") && strings.Contains(lower, "delete") {
			t.Errorf("forbidden network delete tool exposed: %s", name)
		}
		if strings.Contains(lower, "zone") && strings.Contains(lower, "delete") {
			t.Errorf("forbidden zone delete tool exposed: %s", name)
		}
		if strings.Contains(lower, "unadopt") {
			t.Errorf("forbidden device unadopt tool exposed: %s", name)
		}
	}
}

func parseAuditLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	raw := strings.TrimSpace(buf.String())
	if raw == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	out := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		rec, err := policy.DecodeStrictObject([]byte(line))
		if err != nil {
			t.Fatalf("invalid audit JSON line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestWriteServerConstructorGuards(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	brk := newMTLSBroker(t, http.NotFoundHandler())

	tests := []struct {
		name    string
		build   func() (*mcp.Server, error)
		wantErr string
	}{
		{"approval nil controller", func() (*mcp.Server, error) { return tools.NewApprovalServer(impl, tools.Backend{Broker: brk}) }, unifi.CodeMCPConfig},
		{"approval nil broker", func() (*mcp.Server, error) { return tools.NewApprovalServer(impl, tools.Backend{Controller: ctrl}) }, unifi.CodeMCPConfig},
		{"approval both nil", func() (*mcp.Server, error) { return tools.NewApprovalServer(impl, tools.Backend{}) }, unifi.CodeMCPConfig},
		{"direct nil controller", func() (*mcp.Server, error) { return tools.NewDirectServer(impl, tools.Backend{}) }, unifi.CodeMCPConfig},
		{"direct non-nil broker", func() (*mcp.Server, error) {
			return tools.NewDirectServer(impl, tools.Backend{Controller: ctrl, Broker: brk})
		}, unifi.CodeMCPConfig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := tc.build()
			if srv != nil {
				t.Fatalf("expected nil server, got non-nil")
			}
			if got := unifi.CodeOf(err); got != tc.wantErr {
				t.Fatalf("error code = %q, want %q (err=%v)", got, tc.wantErr, err)
			}
		})
	}
}

func TestModeToolInventoryAndAnnotations(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	brk := newMTLSBroker(t, http.NotFoundHandler())

	// Verify returned slices are cloned.
	aNames := tools.ApprovalToolNames()
	aNames[0] = "mutated"
	if tools.ApprovalToolNames()[0] == "mutated" {
		t.Fatal("ApprovalToolNames did not return a clone")
	}
	dNames := tools.DirectToolNames()
	dNames[0] = "mutated"
	if tools.DirectToolNames()[0] == "mutated" {
		t.Fatal("DirectToolNames did not return a clone")
	}

	readOnlySet := map[string]bool{}
	for _, n := range tools.DiagnosticToolNames() {
		readOnlySet[n] = true
	}

	t.Run("mode 1 no forbidden tools", func(t *testing.T) {
		session := connectServer(t, tools.NewReadOnlyServer(impl, tools.Backend{Diagnostics: newStubDiagAPI()}))
		listed, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(listed.Tools))
		for _, tool := range listed.Tools {
			got = append(got, tool.Name)
		}
		if len(got) != 11 {
			t.Fatalf("len(tools) = %d, want 11", len(got))
		}
		assertNoForbiddenTools(t, got)
	})

	t.Run("mode 2 approval", func(t *testing.T) {
		srv, err := tools.NewApprovalServer(impl, tools.Backend{
			Diagnostics: newStubDiagAPI(),
			Controller:  ctrl,
			Broker:      brk,
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		initRes := session.InitializeResult()
		if initRes.Instructions != tools.ApprovalInstructions {
			t.Fatalf("mode 2 instructions mismatch: %q", initRes.Instructions)
		}
		if initRes.Capabilities == nil || initRes.Capabilities.Prompts == nil {
			t.Fatalf("mode 2 capabilities.prompts is nil")
		}
		listed, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		want := append(tools.DiagnosticToolNames(), tools.ApprovalToolNames()...)
		slices.Sort(want)

		got := make([]string, 0, len(listed.Tools))
		for _, tool := range listed.Tools {
			got = append(got, tool.Name)
			if tool.Title == "" {
				t.Errorf("tool %s has empty title", tool.Name)
			}
			assertSchemaClosed(t, tool.Name, tool.InputSchema)
			if readOnlySet[tool.Name] || tool.Name == "unifi_firewall_request_status" || tool.Name == "unifi_firewall_list_requests" {
				assertAnnotations(t, tool.Name, tool.Annotations, true, false, true)
			} else {
				assertAnnotations(t, tool.Name, tool.Annotations, false, false, false)
			}
		}
		slices.Sort(got)
		if len(got) != 21 || !slices.Equal(got, want) {
			t.Fatalf("tools = %v (len %d), want %v (len 21)", got, len(got), want)
		}
		assertNoForbiddenTools(t, got)
	})

	t.Run("mode 3 direct", func(t *testing.T) {
		srv, err := tools.NewDirectServer(impl, tools.Backend{
			Diagnostics: newStubDiagAPI(),
			Controller:  ctrl,
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		initRes := session.InitializeResult()
		if initRes.Instructions != tools.DirectInstructions {
			t.Fatalf("mode 3 instructions mismatch: %q", initRes.Instructions)
		}
		if initRes.Capabilities == nil || initRes.Capabilities.Prompts == nil {
			t.Fatalf("mode 3 capabilities.prompts is nil")
		}
		listed, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		want := append(tools.DiagnosticToolNames(), tools.DirectToolNames()...)
		slices.Sort(want)

		got := make([]string, 0, len(listed.Tools))
		for _, tool := range listed.Tools {
			got = append(got, tool.Name)
			if tool.Title == "" {
				t.Errorf("tool %s has empty title", tool.Name)
			}
			assertSchemaClosed(t, tool.Name, tool.InputSchema)
			if readOnlySet[tool.Name] {
				assertAnnotations(t, tool.Name, tool.Annotations, true, false, true)
			} else {
				assertAnnotations(t, tool.Name, tool.Annotations, false, true, false)
			}
		}
		slices.Sort(got)
		if len(got) != 19 || !slices.Equal(got, want) {
			t.Fatalf("tools = %v (len %d), want %v (len 19)", got, len(got), want)
		}
		assertNoForbiddenTools(t, got)
	})
}

func TestApprovalSubmitAllSevenProposals(t *testing.T) {
	var mu sync.Mutex
	var submitted []*policy.Proposal
	brk := newMTLSBroker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != broker.Prefix {
			http.Error(w, "unexpected route", http.StatusNotFound)
			return
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(r.Body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		obj, err := policy.DecodeStrictObject(buf.Bytes())
		if err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		parsed, err := policy.ParseProposal(obj)
		if err != nil {
			http.Error(w, "invalid proposal", http.StatusUnprocessableEntity)
			return
		}
		mu.Lock()
		submitted = append(submitted, parsed)
		mu.Unlock()
		resp, _ := json.Marshal(map[string]any{
			"request_id":   testReq1,
			"status":       "pending",
			"approval_url": "https://broker.example.test" + broker.Prefix + "/" + testReq1 + "/approval",
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	}))

	api := newFakeControllerAPI()
	ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
	srv, err := tools.NewApprovalServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Broker:     brk,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	cases := []struct {
		tool   string
		args   map[string]any
		wantOp string
	}{
		{
			tool: "unifi_firewall_create_request",
			args: map[string]any{
				"site_id": testSite,
				"rule":    newCreateRuleInput(testSrcZone, testDstZone, "Allow Web"),
				"reason":  "create lab rule",
			},
			wantOp: policy.OpCreate,
		},
		{
			tool: "unifi_firewall_update_request",
			args: map[string]any{
				"site_id":   testSite,
				"policy_id": testPol1,
				"edit":      map[string]any{"description": "updated"},
				"reason":    "update lab rule",
			},
			wantOp: policy.OpUpdate,
		},
		{
			tool: "unifi_firewall_delete_request",
			args: map[string]any{
				"site_id":   testSite,
				"policy_id": testPol2,
				"reason":    "delete lab rule",
			},
			wantOp: policy.OpDelete,
		},
		{
			tool: "unifi_firewall_reorder_request",
			args: map[string]any{
				"site_id":          testSite,
				"source_zone":      testSrcZone,
				"destination_zone": testDstZone,
				"order": map[string]any{
					"beforeSystemDefined": []any{},
					"afterSystemDefined":  []any{testPol2, testPol1},
				},
				"reason": "reorder lab rules",
			},
			wantOp: policy.OpReorder,
		},
		{
			tool: "unifi_traffic_list_create_request",
			args: map[string]any{
				"site_id": testSite,
				"traffic_list": map[string]any{
					"name":  "NewPorts",
					"type":  "PORTS",
					"items": []any{map[string]any{"type": "PORT_NUMBER", "value": float64(8443)}},
				},
				"reason": "create lab list",
			},
			wantOp: policy.OpTrafficListCreate,
		},
		{
			tool: "unifi_traffic_list_update_request",
			args: map[string]any{
				"site_id": testSite,
				"list_id": testList1,
				"traffic_list": map[string]any{
					"name":  "LabAddrsUpdated",
					"type":  "IPV4_ADDRESSES",
					"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.20"}},
				},
				"reason": "update lab list",
			},
			wantOp: policy.OpTrafficListUpdate,
		},
		{
			tool: "unifi_traffic_list_delete_request",
			args: map[string]any{
				"site_id": testSite,
				"list_id": testList2,
				"reason":  "delete unused list",
			},
			wantOp: policy.OpTrafficListDelete,
		},
	}

	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			res := callJSON(t, session, tc.tool, tc.args)
			if res.IsError {
				t.Fatalf("unexpected error: %s", resultText(t, res))
			}
			out, err := policy.DecodeStrictObject([]byte(resultText(t, res)))
			if err != nil {
				t.Fatalf("invalid result JSON: %v", err)
			}
			if out["request_id"] != testReq1 || out["status"] != "pending" {
				t.Fatalf("unexpected submit response: %v", out)
			}
			mu.Lock()
			got := submitted[len(submitted)-1]
			mu.Unlock()
			if got.Operation != tc.wantOp {
				t.Fatalf("submitted op = %q, want %q", got.Operation, tc.wantOp)
			}
		})
	}
	if api.writeCount() != 0 {
		t.Fatalf("controller received %d writes in approval mode, want 0", api.writeCount())
	}
}

func TestApprovalRequestStatusAndListRequests(t *testing.T) {
	var (
		mu         sync.Mutex
		listStatus int = http.StatusOK
		listBody       = `{"requests":[]}`
		lastQuery  url.Values
	)
	brk := newMTLSBroker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		status := listStatus
		body := listBody
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix+"/"+testReq1:
			_, _ = w.Write([]byte(`{"request_id":"` + testReq1 + `","status":"approved","execution_state":"completed","result":{"state":"succeeded","code":"UNIFI_VERIFIED","observed_policy_id":"` + testPol1 + `","observed_list_id":null}}`))
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix:
			mu.Lock()
			lastQuery = r.URL.Query()
			mu.Unlock()
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"` + testCanary + `"}`))
		}
	}))

	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	srv, err := tools.NewApprovalServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Broker:     brk,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	// request_status success
	res := callJSON(t, session, "unifi_firewall_request_status", map[string]any{"request_id": testReq1})
	if res.IsError {
		t.Fatalf("status error: %s", resultText(t, res))
	}
	obj, err := policy.DecodeStrictObject([]byte(resultText(t, res)))
	if err != nil {
		t.Fatal(err)
	}
	if obj["request_id"] != testReq1 || obj["status"] != "approved" {
		t.Fatalf("unexpected status response: %v", obj)
	}

	// list_requests empty slice serializes as [] not null
	res = callJSON(t, session, "unifi_firewall_list_requests", map[string]any{})
	if res.IsError {
		t.Fatalf("list error: %s", resultText(t, res))
	}
	if got := resultText(t, res); !strings.Contains(got, `"requests":[]`) {
		t.Fatalf("expected non-nil empty requests array, got %s", got)
	}
	mu.Lock()
	if gotLimit := lastQuery.Get("limit"); gotLimit != "20" {
		mu.Unlock()
		t.Fatalf("default limit query = %q, want 20", gotLimit)
	}
	mu.Unlock()

	// list_requests explicit status and limit
	res = callJSON(t, session, "unifi_firewall_list_requests", map[string]any{"status": "pending", "limit": 5})
	if res.IsError {
		t.Fatalf("list filtered error: %s", resultText(t, res))
	}
	mu.Lock()
	if lastQuery.Get("status") != "pending" || lastQuery.Get("limit") != "5" {
		mu.Unlock()
		t.Fatalf("unexpected list query: %v", lastQuery)
	}
	mu.Unlock()

	// Explicit limit 0 must fail closed with UNIFI_INPUT_INVALID.
	for _, raw := range []string{`{"limit":0}`, `{"limit":-1}`, `{"limit":101}`, `{"limit":1.5}`} {
		res = callRaw(t, session, "unifi_firewall_list_requests", raw)
		if !res.IsError || !strings.Contains(resultText(t, res), unifi.CodeInputInvalid) {
			t.Fatalf("limit %s -> (%v, %s), want UNIFI_INPUT_INVALID", raw, res.IsError, resultText(t, res))
		}
	}

	// Broker HTTP 404 and 405 -> UNIFI_BROKER_UNSUPPORTED; 429 -> UNIFI_BROKER_RATE_LIMITED without canary leak.
	for _, tc := range []struct {
		code int
		want string
	}{
		{http.StatusNotFound, unifi.CodeBrokerUnsupported},
		{http.StatusMethodNotAllowed, unifi.CodeBrokerUnsupported},
		{http.StatusTooManyRequests, unifi.CodeBrokerRateLimited},
	} {
		mu.Lock()
		listStatus = tc.code
		listBody = `{"detail":"` + testCanary + `"}`
		mu.Unlock()

		res = callJSON(t, session, "unifi_firewall_list_requests", map[string]any{})
		txt := resultText(t, res)
		if !res.IsError || !strings.Contains(txt, tc.want) {
			t.Fatalf("HTTP %d -> (%v, %s), want %s", tc.code, res.IsError, txt, tc.want)
		}
		if strings.Contains(txt, testCanary) {
			t.Fatalf("HTTP %d leaked broker response body marker: %s", tc.code, txt)
		}
	}
}

func TestApprovalRefusalsAndStrictDecoding(t *testing.T) {
	var submitCount int
	brk := newMTLSBroker(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		submitCount++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	api := newFakeControllerAPI()
	ctrl := firewall.NewController(api, newTestScope(true, []string{testPol1}), policy.ScopeOptions{})
	srv, err := tools.NewApprovalServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Broker:     brk,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	tests := []struct {
		name     string
		tool     string
		rawArgs  string
		wantCode string
	}{
		{
			name:     "out of scope zone pair",
			tool:     "unifi_firewall_create_request",
			rawArgs:  `{"site_id":"` + testSite + `","rule":{"action":{"allowReturnTraffic":true,"type":"ALLOW"},"destination":{"zoneId":"` + testOtherZone + `"},"ipProtocolScope":{"ipVersion":"IPV4"},"loggingEnabled":false,"name":"OutOfScope","source":{"zoneId":"` + testSrcZone + `"}},"reason":"test"}`,
			wantCode: unifi.CodeTargetRefused,
		},
		{
			name:     "protected policy refused",
			tool:     "unifi_firewall_delete_request",
			rawArgs:  `{"site_id":"` + testSite + `","policy_id":"` + testPol1 + `","reason":"test"}`,
			wantCode: unifi.CodeTargetRefused,
		},
		{
			name:     "system defined policy refused",
			tool:     "unifi_firewall_delete_request",
			rawArgs:  `{"site_id":"` + testSite + `","policy_id":"` + testPolSys + `","reason":"test"}`,
			wantCode: unifi.CodeTargetRefused,
		},
		{
			name:     "default index policy refused",
			tool:     "unifi_firewall_delete_request",
			rawArgs:  `{"site_id":"` + testSite + `","policy_id":"` + testPolDef + `","reason":"test"}`,
			wantCode: unifi.CodeTargetRefused,
		},
		{
			name:     "null rule object",
			tool:     "unifi_firewall_create_request",
			rawArgs:  `{"site_id":"` + testSite + `","rule":null,"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "duplicate key in rule object",
			tool:     "unifi_firewall_create_request",
			rawArgs:  `{"site_id":"` + testSite + `","rule":{"name":"` + testCanary + `","name":"second"},"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "unknown key in order",
			tool:     "unifi_firewall_reorder_request",
			rawArgs:  `{"site_id":"` + testSite + `","source_zone":"` + testSrcZone + `","destination_zone":"` + testDstZone + `","order":{"beforeSystemDefined":[],"afterSystemDefined":[],"` + testCanary + `":[]},"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "null beforeSystemDefined",
			tool:     "unifi_firewall_reorder_request",
			rawArgs:  `{"site_id":"` + testSite + `","source_zone":"` + testSrcZone + `","destination_zone":"` + testDstZone + `","order":{"beforeSystemDefined":null,"afterSystemDefined":[]},"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "null element in afterSystemDefined",
			tool:     "unifi_firewall_reorder_request",
			rawArgs:  `{"site_id":"` + testSite + `","source_zone":"` + testSrcZone + `","destination_zone":"` + testDstZone + `","order":{"beforeSystemDefined":[],"afterSystemDefined":[null]},"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "duplicate key in order",
			tool:     "unifi_firewall_reorder_request",
			rawArgs:  `{"site_id":"` + testSite + `","source_zone":"` + testSrcZone + `","destination_zone":"` + testDstZone + `","order":{"beforeSystemDefined":[],"beforeSystemDefined":[],"afterSystemDefined":[]},"reason":"test"}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "blank reason",
			tool:     "unifi_firewall_delete_request",
			rawArgs:  `{"site_id":"` + testSite + `","policy_id":"` + testPol2 + `","reason":"   "}`,
			wantCode: unifi.CodeInputInvalid,
		},
		{
			name:     "unknown top level arg",
			tool:     "unifi_firewall_delete_request",
			rawArgs:  `{"site_id":"` + testSite + `","policy_id":"` + testPol2 + `","reason":"test","` + testCanary + `":true}`,
			wantCode: unifi.CodeInputInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      tc.tool,
				Arguments: stdjson.RawMessage(tc.rawArgs),
			})
			if err != nil {
				// SDK may pass through or decode; verify via json.RawMessage style if needed.
				t.Fatalf("CallTool transport error: %v", err)
			}
			txt := resultText(t, res)
			if !res.IsError || !strings.Contains(txt, tc.wantCode) {
				t.Fatalf("got (%v, %s), want %s", res.IsError, txt, tc.wantCode)
			}
			if strings.Contains(txt, testCanary) {
				t.Fatalf("error leaked canary marker: %s", txt)
			}
		})
	}
	if submitCount != 0 || api.writeCount() != 0 {
		t.Fatalf("submitCount=%d writes=%d, want 0 and 0", submitCount, api.writeCount())
	}
}

func TestDirectAllSevenOperationsAndAuditLogs(t *testing.T) {
	api := newFakeControllerAPI()
	ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
	var stderr bytes.Buffer
	srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Stderr:     &stderr,
		Now:        func() time.Time { return fixedAuditTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	cases := []struct {
		tool   string
		args   map[string]any
		wantOp string
	}{
		{
			tool: "unifi_firewall_create_direct",
			args: map[string]any{
				"site_id": testSite,
				"rule":    newCreateRuleInput(testSrcZone, testDstZone, "Direct Rule"),
				"reason":  "direct create",
			},
			wantOp: policy.OpCreate,
		},
		{
			tool: "unifi_firewall_update_direct",
			args: map[string]any{
				"site_id":   testSite,
				"policy_id": testPol1,
				"edit":      map[string]any{"description": "direct update"},
				"reason":    "direct update",
			},
			wantOp: policy.OpUpdate,
		},
		{
			tool: "unifi_firewall_reorder_direct",
			args: map[string]any{
				"site_id":          testSite,
				"source_zone":      testSrcZone,
				"destination_zone": testDstZone,
				"order": map[string]any{
					"beforeSystemDefined": []any{},
					"afterSystemDefined":  []any{testPol2, testPol1, testPolNew},
				},
				"reason": "direct reorder",
			},
			wantOp: policy.OpReorder,
		},
		{
			tool: "unifi_firewall_delete_direct",
			args: map[string]any{
				"site_id":   testSite,
				"policy_id": testPolNew,
				"reason":    "direct delete",
			},
			wantOp: policy.OpDelete,
		},
		{
			tool: "unifi_traffic_list_create_direct",
			args: map[string]any{
				"site_id": testSite,
				"traffic_list": map[string]any{
					"name":  "DirectPorts",
					"type":  "PORTS",
					"items": []any{map[string]any{"type": "PORT_NUMBER", "value": float64(8443)}},
				},
				"reason": "direct list create",
			},
			wantOp: policy.OpTrafficListCreate,
		},
		{
			tool: "unifi_traffic_list_update_direct",
			args: map[string]any{
				"site_id": testSite,
				"list_id": testList1,
				"traffic_list": map[string]any{
					"name":  "LabAddrsV2",
					"type":  "IPV4_ADDRESSES",
					"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.30"}},
				},
				"reason": "direct list update",
			},
			wantOp: policy.OpTrafficListUpdate,
		},
		{
			tool: "unifi_traffic_list_delete_direct",
			args: map[string]any{
				"site_id": testSite,
				"list_id": testList2,
				"reason":  "direct list delete",
			},
			wantOp: policy.OpTrafficListDelete,
		},
	}

	wantTS := fixedAuditTime.UTC().Format(time.RFC3339)
	for i, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			res := callJSON(t, session, tc.tool, tc.args)
			if res.IsError {
				t.Fatalf("unexpected error: %s", resultText(t, res))
			}
			out, err := policy.DecodeStrictObject([]byte(resultText(t, res)))
			if err != nil {
				t.Fatal(err)
			}
			if out["state"] != "succeeded" || out["code"] != unifi.CodeVerified || out["unscoped"] != false {
				t.Fatalf("unexpected outcome: %v", out)
			}
			logs := parseAuditLines(t, &stderr)
			if len(logs) != i+1 {
				t.Fatalf("audit line count = %d, want %d", len(logs), i+1)
			}
			rec := logs[i]
			if rec["event"] != "unifi.direct.outcome" || rec["level"] != "info" || rec["operation"] != tc.wantOp ||
				rec["state"] != "succeeded" || rec["code"] != unifi.CodeVerified || rec["unscoped"] != false || rec["timestamp"] != wantTS {
				t.Fatalf("unexpected audit record: %v", rec)
			}
		})
	}
}

func TestDirectLostResponseReadBack(t *testing.T) {
	t.Run("applied despite lost response", func(t *testing.T) {
		api := newFakeControllerAPI()
		api.lostWriteErr = unifi.NewError(unifi.CodeUpstreamUnavailable, testCanary)
		ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
		var stderr bytes.Buffer
		srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
			Controller: ctrl,
			Stderr:     &stderr,
			Now:        func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		res := callJSON(t, session, "unifi_firewall_update_direct", map[string]any{
			"site_id":   testSite,
			"policy_id": testPol1,
			"edit":      map[string]any{"description": "after lost response"},
			"reason":    "lost response applied",
		})
		txt := resultText(t, res)
		if res.IsError {
			t.Fatalf("unexpected error: %s", txt)
		}
		if strings.Contains(txt, testCanary) || strings.Contains(stderr.String(), testCanary) {
			t.Fatal("leaked lost-write error marker")
		}
		out, _ := policy.DecodeStrictObject([]byte(txt))
		if out["state"] != "succeeded" || out["code"] != unifi.CodeVerified || out["observed_policy_id"] != testPol1 {
			t.Fatalf("unexpected outcome: %v", out)
		}
		logs := parseAuditLines(t, &stderr)
		if len(logs) != 1 || logs[0]["level"] != "info" || logs[0]["state"] != "succeeded" {
			t.Fatalf("unexpected audit logs: %v", logs)
		}
		if api.writeCount() != 1 {
			t.Fatalf("writes = %d, want 1", api.writeCount())
		}
	})

	t.Run("not applied after lost response", func(t *testing.T) {
		api := newFakeControllerAPI()
		api.ignoreWrite = true
		api.lostWriteErr = unifi.NewError(unifi.CodeUpstreamUnavailable, testCanary)
		ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
		var stderr bytes.Buffer
		srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
			Controller: ctrl,
			Stderr:     &stderr,
			Now:        func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		res := callJSON(t, session, "unifi_firewall_update_direct", map[string]any{
			"site_id":   testSite,
			"policy_id": testPol1,
			"edit":      map[string]any{"description": "not applied"},
			"reason":    "lost response uncertain",
		})
		txt := resultText(t, res)
		if res.IsError {
			t.Fatalf("expected uncertain result without IsError, got %s", txt)
		}
		if strings.Contains(txt, testCanary) || strings.Contains(stderr.String(), testCanary) {
			t.Fatal("leaked lost-write error marker")
		}
		out, _ := policy.DecodeStrictObject([]byte(txt))
		if out["state"] != "uncertain" || out["code"] != unifi.CodeReadbackUnverified || out["observed_policy_id"] != testPol1 {
			t.Fatalf("unexpected outcome: %v", out)
		}
		logs := parseAuditLines(t, &stderr)
		if len(logs) != 1 || logs[0]["level"] != "error" || logs[0]["state"] != "uncertain" {
			t.Fatalf("unexpected audit logs: %v", logs)
		}
		if api.writeCount() != 1 {
			t.Fatalf("writes = %d, want 1 (no replay)", api.writeCount())
		}
	})
}

func TestDirectScanIncompleteRefusal(t *testing.T) {
	api := newFakeControllerAPI()
	api.scanIncomplete = true
	ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
	var stderr bytes.Buffer
	srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Stderr:     &stderr,
		Now:        func() time.Time { return fixedAuditTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	res := callJSON(t, session, "unifi_traffic_list_delete_direct", map[string]any{
		"site_id": testSite,
		"list_id": testList2,
		"reason":  "delete during incomplete scan",
	})
	txt := resultText(t, res)
	if !res.IsError || !strings.Contains(txt, unifi.CodeScanIncomplete) {
		t.Fatalf("got (%v, %s), want UNIFI_SCAN_INCOMPLETE", res.IsError, txt)
	}
	if api.writeCount() != 0 {
		t.Fatalf("writes = %d, want 0", api.writeCount())
	}
	logs := parseAuditLines(t, &stderr)
	if len(logs) != 1 {
		t.Fatalf("audit line count = %d, want 1", len(logs))
	}
	rec := logs[0]
	if rec["event"] != "unifi.direct.outcome" || rec["level"] != "warning" || rec["state"] != "refused" ||
		rec["code"] != unifi.CodeScanIncomplete || rec["operation"] != policy.OpTrafficListDelete || rec["target_id"] != testList2 {
		t.Fatalf("unexpected audit record: %v", rec)
	}
}

func TestDirectUnscopedWithAndWithoutScope(t *testing.T) {
	t.Run("unscoped with scope.json waives targets but keeps protected and allow_reorder", func(t *testing.T) {
		api := newFakeControllerAPI()
		scope := newTestScope(false, []string{testPol1})
		ctrl := firewall.NewController(api, scope, policy.ScopeOptions{Unscoped: true})
		var stderr bytes.Buffer
		srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
			Controller: ctrl,
			Stderr:     &stderr,
			Now:        func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)

		// Unlisted zone pair allowed when unscoped.
		res := callJSON(t, session, "unifi_firewall_create_direct", map[string]any{
			"site_id": testOtherSite,
			"rule":    newCreateRuleInput(testSrcZone, testOtherZone, "Unscoped Rule"),
			"reason":  "unscoped create",
		})
		if res.IsError {
			t.Fatalf("unscoped create failed: %s", resultText(t, res))
		}
		out, _ := policy.DecodeStrictObject([]byte(resultText(t, res)))
		if out["unscoped"] != true || out["state"] != "succeeded" {
			t.Fatalf("unexpected outcome: %v", out)
		}

		// Unlisted traffic_list_sites allowed when unscoped.
		res = callJSON(t, session, "unifi_traffic_list_create_direct", map[string]any{
			"site_id": testOtherSite,
			"traffic_list": map[string]any{
				"name":  "UnscopedPorts",
				"type":  "PORTS",
				"items": []any{map[string]any{"type": "PORT_NUMBER", "value": float64(443)}},
			},
			"reason": "unscoped list create",
		})
		if res.IsError {
			t.Fatalf("unscoped list create failed: %s", resultText(t, res))
		}

		beforeWrites := api.writeCount()

		// protected_policy_ids still enforced.
		res = callJSON(t, session, "unifi_firewall_update_direct", map[string]any{
			"site_id":   testSite,
			"policy_id": testPol1,
			"edit":      map[string]any{"description": "blocked"},
			"reason":    "protected blocked",
		})
		if !res.IsError || !strings.Contains(resultText(t, res), unifi.CodeTargetRefused) {
			t.Fatalf("protected update got (%v, %s), want UNIFI_TARGET_REFUSED", res.IsError, resultText(t, res))
		}

		// allow_reorder: false still enforced.
		res = callJSON(t, session, "unifi_firewall_reorder_direct", map[string]any{
			"site_id":          testSite,
			"source_zone":      testSrcZone,
			"destination_zone": testDstZone,
			"order": map[string]any{
				"beforeSystemDefined": []any{},
				"afterSystemDefined":  []any{testPol2, testPol1},
			},
			"reason": "reorder blocked",
		})
		if !res.IsError || !strings.Contains(resultText(t, res), unifi.CodeTargetRefused) {
			t.Fatalf("reorder got (%v, %s), want UNIFI_TARGET_REFUSED", res.IsError, resultText(t, res))
		}

		if api.writeCount() != beforeWrites {
			t.Fatalf("blocked ops performed writes: before=%d after=%d", beforeWrites, api.writeCount())
		}
		logs := parseAuditLines(t, &stderr)
		if len(logs) != 4 || logs[2]["level"] != "warning" || logs[2]["unscoped"] != true || logs[3]["level"] != "warning" || logs[3]["unscoped"] != true {
			t.Fatalf("unexpected audit logs: %v", logs)
		}
	})

	t.Run("unscoped without scope.json still refuses system and default-index policies", func(t *testing.T) {
		api := newFakeControllerAPI()
		ctrl := firewall.NewController(api, nil, policy.ScopeOptions{Unscoped: true})
		var stderr bytes.Buffer
		srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
			Controller: ctrl,
			Stderr:     &stderr,
			Now:        func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)

		for _, polID := range []string{testPolSys, testPolDef} {
			res := callJSON(t, session, "unifi_firewall_delete_direct", map[string]any{
				"site_id":   testSite,
				"policy_id": polID,
				"reason":    "must refuse hard block",
			})
			if !res.IsError || !strings.Contains(resultText(t, res), unifi.CodeTargetRefused) {
				t.Fatalf("policy %s got (%v, %s), want UNIFI_TARGET_REFUSED", polID, res.IsError, resultText(t, res))
			}
		}
		if api.writeCount() != 0 {
			t.Fatalf("writes = %d, want 0", api.writeCount())
		}
		logs := parseAuditLines(t, &stderr)
		if len(logs) != 2 {
			t.Fatalf("audit line count = %d, want 2", len(logs))
		}
		for i, polID := range []string{testPolSys, testPolDef} {
			if logs[i]["level"] != "warning" || logs[i]["state"] != "refused" || logs[i]["code"] != unifi.CodeTargetRefused ||
				logs[i]["unscoped"] != true || logs[i]["target_id"] != polID {
				t.Fatalf("audit[%d] = %v", i, logs[i])
			}
		}
	})
}

func TestDirectErrorAndAuditLogNonLeak(t *testing.T) {
	api := newFakeControllerAPI()
	ctrl := firewall.NewController(api, newTestScope(true, nil), policy.ScopeOptions{})
	var stderr bytes.Buffer
	srv, err := tools.NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, tools.Backend{
		Controller: ctrl,
		Stderr:     &stderr,
		Now:        func() time.Time { return fixedAuditTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectServer(t, srv)

	// Invalid non-UUID policy_id carrying canary must not appear in error or audit record.
	res := callJSON(t, session, "unifi_firewall_delete_direct", map[string]any{
		"site_id":   testSite,
		"policy_id": testCanary,
		"reason":    "non-leak check",
	})
	txt := resultText(t, res)
	if !res.IsError || !strings.Contains(txt, unifi.CodeInputInvalid) {
		t.Fatalf("got (%v, %s), want UNIFI_INPUT_INVALID", res.IsError, txt)
	}
	if strings.Contains(txt, testCanary) || strings.Contains(stderr.String(), testCanary) {
		t.Fatalf("canary leaked: err=%q stderr=%q", txt, stderr.String())
	}
	logs := parseAuditLines(t, &stderr)
	if len(logs) != 1 {
		t.Fatalf("audit count = %d, want 1", len(logs))
	}
	if _, hasTarget := logs[0]["target_id"]; hasTarget {
		t.Fatalf("invalid target_id should not be logged: %v", logs[0])
	}

	// Duplicate key in rule carrying canary must not leak.
	res, err = session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "unifi_firewall_create_direct",
		Arguments: stdjson.RawMessage(`{"site_id":"` + testSite + `","rule":{"name":"` + testCanary + `","name":"dup"},"reason":"dup check"}`),
	})
	if err != nil {
		t.Fatalf("CallTool error: %v", err)
	}
	txt = resultText(t, res)
	if !res.IsError || !strings.Contains(txt, unifi.CodeInputInvalid) {
		t.Fatalf("got (%v, %s), want UNIFI_INPUT_INVALID", res.IsError, txt)
	}
	if strings.Contains(txt, testCanary) || strings.Contains(stderr.String(), testCanary) {
		t.Fatalf("canary leaked on duplicate key: err=%q stderr=%q", txt, stderr.String())
	}
}
