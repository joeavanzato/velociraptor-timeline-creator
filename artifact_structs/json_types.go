package artifact_structs

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// FlexString accepts any JSON value and keeps it as text: strings are unquoted, null is empty and everything else
// (numbers, bools, arrays, objects) is kept as its raw JSON. Use it for fields Velociraptor emits with varying types,
// e.g. Uid as 1000 in one row and "18" in another. Numbers stay verbatim - decoding into any would turn a RID like
// 1234567 into float64 and print it as 1.234567e+06.
type FlexString string

func (f *FlexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) > 0 && b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = FlexString(s)
	case string(b) == "null":
		*f = ""
	default:
		*f = FlexString(b)
	}
	return nil
}

// unmarshalLine decodes one JSONL row into v. UseNumber keeps numbers that land in any-typed fields as their literal
// text (json.Number); as float64, fmt prints them in exponent form from 1e6 up (a RID of 1234567 became 1.234567e+06).
func unmarshalLine(line string, v any) error {
	return unmarshalNumbers([]byte(line), v)
}

func unmarshalNumbers(b []byte, v any) error {
	err := decodeNumbers(b, v)
	var typeErr *json.UnmarshalTypeError
	var timeErr *time.ParseError
	if !errors.As(err, &typeErr) && !errors.As(err, &timeErr) {
		return err
	}
	// Velociraptor emits the same field with different JSON types across versions and hosts ("0x1f" vs 31, "true" vs
	// true, a username where a bool was expected). Rather than drop the row, coerce every value to the type the struct
	// wants and decode again; values that cannot be converted are left at their zero value.
	var generic any
	if decodeNumbers(b, &generic) != nil {
		return err
	}
	fixed, ok := coerceJSON(generic, reflect.TypeOf(v))
	if !ok {
		return err
	}
	nb, mErr := json.Marshal(fixed)
	if mErr != nil {
		return err
	}
	reflect.ValueOf(v).Elem().SetZero()
	return decodeNumbers(nb, v)
}

func decodeNumbers(b []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	return decoder.Decode(v)
}

var timeType = reflect.TypeOf(time.Time{})

var unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// coerceJSON converts a generic decoded value (from UseNumber) so it decodes cleanly into t. ok=false means the value
// cannot be converted and its key should be dropped.
func coerceJSON(v any, t reflect.Type) (any, bool) {
	if v == nil {
		return nil, true
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == timeType {
		// "" or a malformed timestamp would fail the whole row; keep only what time.Time can parse.
		s, isStr := v.(string)
		_, err := time.Parse(time.RFC3339Nano, s)
		return v, isStr && err == nil
	}
	// Types that decode themselves (FlexString, time.Time, json.RawMessage) get the value untouched; OneOrMany is an
	// Unmarshaler too but still needs its elements coerced, so slices of non-bytes fall through.
	if reflect.PointerTo(t).Implements(unmarshalerType) && !(t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8) {
		return v, true
	}
	switch t.Kind() {
	case reflect.Interface:
		return v, true
	case reflect.String:
		switch x := v.(type) {
		case string:
			return x, true
		case json.Number:
			return x.String(), true
		case bool:
			return strconv.FormatBool(x), true
		default:
			b, err := json.Marshal(x)
			return string(b), err == nil
		}
	case reflect.Bool:
		switch x := v.(type) {
		case bool:
			return x, true
		case json.Number:
			f, err := x.Float64()
			return f != 0, err == nil
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(x))
			return b, err == nil
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n, ok := jsonInt(v); ok && !reflect.New(t).Elem().OverflowInt(n) {
			return json.Number(strconv.FormatInt(n, 10)), true
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if n, ok := jsonUint(v); ok && !reflect.New(t).Elem().OverflowUint(n) {
			return json.Number(strconv.FormatUint(n, 10)), true
		}
	case reflect.Float32, reflect.Float64:
		if f, ok := jsonFloat(v); ok {
			return json.Number(strconv.FormatFloat(f, 'f', -1, 64)), true
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return v, true // []byte decodes from base64 text; leave it to encoding/json
		}
		items, isList := v.([]any)
		if !isList {
			items = []any{v} // a single value where a list was expected
		}
		out := make([]any, len(items))
		for i, item := range items {
			out[i], _ = coerceJSON(item, t.Elem()) // unconvertible -> null -> zero value
		}
		return out, true
	case reflect.Map:
		m, isMap := v.(map[string]any)
		if !isMap {
			return nil, false
		}
		for k, item := range m {
			if c, ok := coerceJSON(item, t.Elem()); ok {
				m[k] = c
			} else {
				delete(m, k)
			}
		}
		return m, true
	case reflect.Struct:
		m, isMap := v.(map[string]any)
		if !isMap {
			return nil, false
		}
		for k, item := range m {
			f, found := jsonField(t, k)
			if !found {
				continue
			}
			if c, ok := coerceJSON(item, f.Type); ok {
				m[k] = c
			} else {
				delete(m, k)
			}
		}
		return m, true
	}
	return nil, false
}

// jsonField finds the struct field encoding/json would decode key into: tag name or field name, case-insensitive.
// ponytail: ignores embedded structs (none in artifact_structs); recurse into Anonymous fields if one appears.
func jsonField(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if strings.EqualFold(name, key) {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// jsonText returns the numeric text of a number, numeric string ("31", "0x1f", " 2.5 ") or bool (1/0).
func jsonText(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		return x.String(), true
	case string:
		return strings.TrimSpace(x), true
	case bool:
		if x {
			return "1", true
		}
		return "0", true
	}
	return "", false
}

func jsonInt(v any) (int64, bool) {
	s, ok := jsonText(v)
	if !ok {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, true
	}
	if u, err := strconv.ParseUint(s, 0, 64); err == nil && u > math.MaxInt64 {
		return int64(u), true // e.g. Keywords 0x8000000000000000: keep the bit pattern
	}
	f, err := strconv.ParseFloat(s, 64)
	return int64(f), err == nil && f >= math.MinInt64 && f < math.MaxInt64
}

func jsonUint(v any) (uint64, bool) {
	s, ok := jsonText(v)
	if !ok {
		return 0, false
	}
	if n, err := strconv.ParseUint(s, 0, 64); err == nil {
		return n, true
	}
	f, err := strconv.ParseFloat(s, 64)
	return uint64(f), err == nil && f >= 0 && f < math.MaxUint64
}

func jsonFloat(v any) (float64, bool) {
	s, ok := jsonText(v)
	if !ok {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, true
	}
	n, err := strconv.ParseInt(s, 0, 64) // hex
	return float64(n), err == nil
}

// floatString prints a float64 in plain decimal. fmt's %v switches to exponent form at 1e6, which garbles epoch
// timestamps, durations and CPU seconds (1740366323.06 printed as 1.74036632306e+09).
func floatString(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// OneOrMany decodes either a JSON array of T or a single T object (Velociraptor collapses one-element lists,
// e.g. Network Info on a host with a single adapter).
type OneOrMany[T any] []T

func (o *OneOrMany[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '{' {
		var one T
		if err := unmarshalNumbers(b, &one); err != nil {
			return err
		}
		*o = OneOrMany[T]{one}
		return nil
	}
	return unmarshalNumbers(b, (*[]T)(o))
}
