// Package policy provides canonical JSON hashing, scope enforcement, and ordering validation
// matching privilege-broker and UniFi Network Integration API contracts.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type jsonNumber string

type jsonFloat float64

// CanonicalJSON encodes v byte-for-byte identically to Python's
// json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False).
// HTML characters (<, >, &) remain literal, code points outside 0x20..0x7E are lowercase \uXXXX
// (UTF-16 surrogate pairs above U+FFFF), keys sort by Unicode code point, and NaN/Inf fail.
// Raw JSON ([]byte or jsontext.Value) preserves exact numeric tokens; Go values preserve
// float32/float64 separately from integer types so 1.0, 0.0, -0.0, and 1e+20 match Python.
func CanonicalJSON(v any) ([]byte, error) {
	var (
		parsed any
		err    error
	)
	switch tv := v.(type) {
	case jsontext.Value:
		parsed, err = decodeCanonicalRaw(tv)
	case []byte:
		parsed, err = decodeCanonicalRaw(tv)
	default:
		parsed, err = normalizeGoValue(reflect.ValueOf(v))
	}
	if err != nil {
		return nil, err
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

func decodeCanonicalRaw(raw []byte) (any, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	parsed, err := readCanonicalValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.New("canonical json input contains trailing data")
	}
	return parsed, nil
}

func normalizeGoValue(rv reflect.Value) (any, error) {
	if !rv.IsValid() {
		return nil, nil
	}
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil, nil
		}
		rv = rv.Elem()
	}
	if rv.Type() == reflect.TypeFor[jsontext.Value]() {
		return decodeCanonicalRaw(rv.Bytes())
	}
	switch rv.Kind() {
	case reflect.Bool:
		return rv.Bool(), nil
	case reflect.String:
		return rv.String(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return jsonNumber(strconv.FormatInt(rv.Int(), 10)), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return jsonNumber(strconv.FormatUint(rv.Uint(), 10)), nil
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("canonical json rejects NaN and Inf numbers")
		}
		return jsonFloat(f), nil
	case reflect.Slice:
		if rv.IsNil() {
			return nil, nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 && rv.Type() == reflect.TypeFor[[]byte]() {
			return decodeCanonicalRaw(rv.Bytes())
		}
		out := make([]any, rv.Len())
		for i := range rv.Len() {
			item, err := normalizeGoValue(rv.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = item
		}
		return out, nil
	case reflect.Array:
		out := make([]any, rv.Len())
		for i := range rv.Len() {
			item, err := normalizeGoValue(rv.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = item
		}
		return out, nil
	case reflect.Map:
		if rv.IsNil() {
			return nil, nil
		}
		if rv.Type().Key().Kind() != reflect.String {
			return nil, fmt.Errorf("unsupported canonical json map key type %s", rv.Type().Key())
		}
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := iter.Key().String()
			if _, exists := out[k]; exists {
				return nil, errors.New("canonical json object contains duplicate key")
			}
			val, err := normalizeGoValue(iter.Value())
			if err != nil {
				return nil, err
			}
			out[k] = val
		}
		return out, nil
	case reflect.Struct:
		out := make(map[string]any)
		if err := appendStructFields(out, rv); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported canonical json type %s", rv.Type())
	}
}

func appendStructFields(out map[string]any, rv reflect.Value) error {
	rt := rv.Type()
	for i := range rt.NumField() {
		sf := rt.Field(i)
		if sf.PkgPath != "" && !sf.Anonymous {
			continue
		}
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, omitEmpty, omitZero := parseJSONTag(tag)
		fv := rv.Field(i)
		if sf.Anonymous && name == "" && fv.Kind() == reflect.Struct {
			if err := appendStructFields(out, fv); err != nil {
				return err
			}
			continue
		}
		if name == "" {
			name = sf.Name
		}
		if omitEmpty && isEmptyValue(fv) {
			continue
		}
		if omitZero && fv.IsZero() {
			continue
		}
		val, err := normalizeGoValue(fv)
		if err != nil {
			return err
		}
		out[name] = val
	}
	return nil
}

func parseJSONTag(tag string) (name string, omitEmpty, omitZero bool) {
	if tag == "" {
		return "", false, false
	}
	parts := strings.Split(tag, ",")
	name = parts[0]
	for _, opt := range parts[1:] {
		switch opt {
		case "omitempty":
			omitEmpty = true
		case "omitzero":
			omitZero = true
		}
	}
	return name, omitEmpty, omitZero
}

func isEmptyValue(rv reflect.Value) bool {
	switch rv.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return rv.Len() == 0
	case reflect.Pointer, reflect.Interface:
		return rv.IsNil()
	default:
		return rv.IsZero()
	}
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
	case jsonFloat:
		formatted, err := formatCanonicalFloat(float64(tv))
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
		case r >= 0x20 && r <= 0x7E:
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
	if err != nil {
		return "", errors.New("canonical json rejects invalid float")
	}
	return formatCanonicalFloat(f)
}

func formatCanonicalFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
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
