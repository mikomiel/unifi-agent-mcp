package policy_test

import (
	"bytes"
	json "encoding/json/v2"
	"math"
	"os"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

type goldenVector struct {
	Name      string `json:"name"`
	InputJSON string `json:"input_json"`
	Canonical string `json:"canonical"`
	SHA256    string `json:"sha256"`
}

func TestCanonicalJSONGoldenVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/canonical_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []goldenVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 12 {
		t.Fatalf("expected at least 12 golden vectors, got %d", len(vectors))
	}
	for _, tc := range vectors {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := policy.CanonicalJSON([]byte(tc.InputJSON))
			if err != nil {
				t.Fatalf("CanonicalJSON failed: %v", err)
			}
			if string(got) != tc.Canonical {
				t.Fatalf("canonical mismatch\ngot:  %s\nwant: %s", got, tc.Canonical)
			}
			digest, err := policy.ProposalDigest([]byte(tc.InputJSON))
			if err != nil {
				t.Fatalf("ProposalDigest failed: %v", err)
			}
			if digest != tc.SHA256 {
				t.Fatalf("sha256 mismatch: got %s, want %s", digest, tc.SHA256)
			}
		})
	}
}

func TestCanonicalJSONStructAndRejections(t *testing.T) {
	target := policy.RuleTarget{
		SiteID:          "11111111-1111-4111-8111-111111111111",
		SourceZone:      "22222222-2222-4222-8222-222222222222",
		DestinationZone: "33333333-3333-4333-8333-333333333333",
	}
	got, err := policy.CanonicalJSON(target)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"destination_zone":"33333333-3333-4333-8333-333333333333","site_id":"11111111-1111-4111-8111-111111111111","source_zone":"22222222-2222-4222-8222-222222222222"}`
	if string(got) != want {
		t.Fatalf("struct canonical = %s, want %s", got, want)
	}

	// Preserve float vs int distinction across Go value inputs (matching Python json.dumps).
	negZero := math.Copysign(0, -1)
	goVal := struct {
		Zero    float64 `json:"zero"`
		NegZero float64 `json:"neg_zero"`
		Whole   float64 `json:"whole"`
		E16     float64 `json:"e16"`
		E20     float64 `json:"e20"`
		IntVal  int     `json:"int_val"`
		Del     string  `json:"del"`
		Omitted string  `json:"omitted,omitempty"`
	}{
		Zero:    0.0,
		NegZero: negZero,
		Whole:   1.0,
		E16:     1e16,
		E20:     1e20,
		IntVal:  1,
		Del:     "a\x7fb",
	}
	gotVal, err := policy.CanonicalJSON(goVal)
	if err != nil {
		t.Fatal(err)
	}
	wantVal := `{"del":"a\u007fb","e16":1e+16,"e20":1e+20,"int_val":1,"neg_zero":-0.0,"whole":1.0,"zero":0.0}`
	if string(gotVal) != wantVal {
		t.Fatalf("Go float/DEL canonical mismatch\ngot:  %s\nwant: %s", gotVal, wantVal)
	}
	gotMap, err := policy.CanonicalJSON(map[string]float64{"x": 1.0})
	if err != nil || string(gotMap) != `{"x":1.0}` {
		t.Fatalf("map float canonical = (%s, %v), want {\"x\":1.0}", gotMap, err)
	}

	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := policy.CanonicalJSON(map[string]float64{"x": bad}); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
	if _, err := policy.CanonicalJSON([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatal("expected error for trailing JSON data")
	}
}

func FuzzCanonicalJSON(f *testing.F) {
	f.Add([]byte(`{"b":"<café>","a":1.0}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, input []byte) {
		out, err := policy.CanonicalJSON(input)
		if err != nil {
			return
		}
		again, err := policy.CanonicalJSON(out)
		if err != nil {
			t.Fatalf("canonical output failed re-canonicalization: %v (%q)", err, out)
		}
		if !bytes.Equal(out, again) {
			t.Fatalf("CanonicalJSON not idempotent:\nfirst:  %q\nsecond: %q", out, again)
		}
	})
}
