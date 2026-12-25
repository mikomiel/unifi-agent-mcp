// Package policy provides canonical JSON hashing, scope enforcement, and ordering validation
// matching privilege-broker and UniFi Network Integration API contracts.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type jsonNumber string

// CanonicalJSON encodes v byte-for-byte identically to Python's
// json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False).
// HTML characters (<, >, &) remain literal, non-ASCII runes are lowercase \uXXXX
// (UTF-16 surrogate pairs above U+FFFF), keys sort by Unicode code point, and NaN/Inf fail.
func CanonicalJSON(v any) ([]byte, error) {
	var raw []byte
	switch tv := v.(type) {
	case jsontext.Value:
		raw = tv
	case []byte:
		raw = tv
	default:
		var err error
		raw, err = json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode value for canonical json: %w", err)
		}
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	parsed, err := readCanonicalValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.New("canonical json input contains trailing data")
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, parsed); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ProposalDigest returns the lowercase hex SHA-256 digest of CanonicalJSON(v).
func ProposalDigest(v any) (string, error) {
	canonical, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func readCanonicalValue(dec *jsontext.Decoder) (any, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, fmt.Errorf("decode canonical json token: %w", err)
	}
	switch tok.Kind() {
	case 'n':
		return nil, nil
	case 't', 'f':
		return tok.Bool(), nil
	case '"':
		return tok.String(), nil
	case '0':
		return jsonNumber(tok.String()), nil
	case '[':
		items := make([]any, 0)
		for dec.PeekKind() != ']' {
			if dec.PeekKind() == 0 {
				return nil, errors.New("unterminated canonical json array")
			}
			item, err := readCanonicalValue(dec)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return items, nil
	case '{':
		obj := make(map[string]any)
		for dec.PeekKind() != '}' {
			if dec.PeekKind() == 0 {
				return nil, errors.New("unterminated canonical json object")
			}
			keyTok, err := dec.ReadToken()
			if err != nil || keyTok.Kind() != '"' {
				return nil, errors.New("canonical json object key must be a string")
			}
			key := keyTok.String()
			if _, exists := obj[key]; exists {
				return nil, errors.New("canonical json object contains duplicate key")
			}
			val, err := readCanonicalValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return obj, nil
	default:
		return nil, fmt.Errorf("unexpected canonical json token kind %q", tok.Kind())
	}
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch tv := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if tv {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeCanonicalString(buf, tv)
	case jsonNumber:
		formatted, err := formatCanonicalNumber(string(tv))
		if err != nil {
			return err
		}
		buf.WriteString(formatted)
	case []any:
		buf.WriteByte('[')
		for i, item := range tv {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		buf.WriteByte('{')
		// Valid UTF-8 byte order matches Unicode code point order used by Python sort_keys=True.
		for i, key := range slices.Sorted(maps.Keys(tv)) {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, key)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, tv[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical json type %T", v)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(buf, `\u%04x`, r)
		case r < 0x80:
			buf.WriteByte(byte(r))
		case r <= 0xFFFF:
			fmt.Fprintf(buf, `\u%04x`, r)
		default:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(buf, `\u%04x\u%04x`, r1, r2)
		}
	}
	buf.WriteByte('"')
}

func formatCanonicalNumber(raw string) (string, error) {
	if !strings.ContainsAny(raw, ".eE") {
		if raw == "-0" {
			return "0", nil
		}
		return raw, nil
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("canonical json rejects NaN and Inf numbers")
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0", nil
		}
		return "0.0", nil
	}
	abs := math.Abs(f)
	// Python's repr(float) switches to scientific notation outside [1e-4, 1e16).
	if abs >= 1e-4 && abs < 1e16 {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.ContainsRune(s, '.') {
			s += ".0"
		}
		return s, nil
	}
	return strconv.FormatFloat(f, 'e', -1, 64), nil
}
