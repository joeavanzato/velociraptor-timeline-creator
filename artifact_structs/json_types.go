package artifact_structs

import (
	"bytes"
	"encoding/json"
	"strconv"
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
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	return decoder.Decode(v)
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
