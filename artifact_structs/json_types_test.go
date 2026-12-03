package artifact_structs

import (
	"testing"
	"time"
)

type coerceInner struct {
	N int `json:"N"`
}

type coerceRow struct {
	Int     int                    `json:"Int"`
	Hex     int64                  `json:"Hex"`
	Big     int64                  `json:"Big"`
	Uint    uint32                 `json:"Uint"`
	Float   float64                `json:"Float"`
	Bool    bool                   `json:"Bool"`
	BoolNum bool                   `json:"BoolNum"`
	Str     string                 `json:"Str"`
	Obj     string                 `json:"Obj"`
	Junk    int                    `json:"Junk"`
	Nested  coerceInner            `json:"Nested"`
	List    []int                  `json:"List"`
	One     OneOrMany[coerceInner] `json:"One"`
	Flex    FlexString             `json:"Flex"`
	When    time.Time              `json:"When"`
	Name    string                 `json:"name"` // matched case-insensitively, like encoding/json
}

func TestUnmarshalCoercesMismatchedTypes(t *testing.T) {
	line := `{"Int":"42","Hex":"0x1f","Big":"0x8000000000000000","Uint":"7","Float":"2.5","Bool":"true","BoolNum":1,
		"Str":123,"Obj":{"a":1},"Junk":"n/a","Nested":{"N":"5"},"List":"9","One":{"N":"3"},"Flex":17,
		"When":"2024-01-02T03:04:05Z","NAME":"joe"}`
	var r coerceRow
	if err := unmarshalLine(line, &r); err != nil {
		t.Fatal(err)
	}
	want := coerceRow{Int: 42, Hex: 31, Big: -9223372036854775808, Uint: 7, Float: 2.5, Bool: true, BoolNum: true,
		Str: "123", Obj: `{"a":1}`, Junk: 0, Nested: coerceInner{5}, List: []int{9}, One: OneOrMany[coerceInner]{{3}},
		Flex: "17", When: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC), Name: "joe"}
	if r.Int != want.Int || r.Hex != want.Hex || r.Big != want.Big || r.Uint != want.Uint || r.Float != want.Float ||
		r.Bool != want.Bool || r.BoolNum != want.BoolNum || r.Str != want.Str || r.Obj != want.Obj || r.Junk != want.Junk ||
		r.Nested != want.Nested || len(r.List) != 1 || r.List[0] != 9 || len(r.One) != 1 || r.One[0] != want.One[0] ||
		r.Flex != want.Flex || !r.When.Equal(want.When) || r.Name != want.Name {
		t.Errorf("got  %+v\nwant %+v", r, want)
	}
}

func TestUnmarshalDropsBadTimestamps(t *testing.T) {
	var r coerceRow
	if err := unmarshalLine(`{"When":"","Int":3}`, &r); err != nil {
		t.Fatal(err)
	}
	if !r.When.IsZero() || r.Int != 3 {
		t.Errorf("got %+v", r)
	}
}

func TestUnmarshalStillRejectsBadJSON(t *testing.T) {
	var r coerceRow
	if unmarshalLine(`{"Int":`, &r) == nil {
		t.Error("expected syntax error")
	}
}
