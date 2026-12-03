package artifact_structs

import "testing"

func TestEvtxKeywordsHexString(t *testing.T) {
	for line, want := range map[string]string{
		`{"System":{"Keywords":"0x8000000000000000"}}`: "0x8000000000000000",
		`{"System":{"Keywords":9223372036854775808}}`:  "9223372036854775808",
	} {
		var e Windows_EventLogs_Evtx
		if err := unmarshalLine(line, &e); err != nil {
			t.Fatal(err)
		}
		if got := string(e.System.Keywords); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestHexAndSizeFieldsAcceptStringsAndNumbers(t *testing.T) {
	var e Windows_EventLogs_Evtx
	if err := unmarshalLine(`{"EventData":{"HexInt1":"0x1f","HexInt2":31}}`, &e); err != nil {
		t.Fatal(err)
	}
	if e.EventData.HexInt1 != "0x1f" || e.EventData.HexInt2 != "31" {
		t.Errorf("got %q %q", e.EventData.HexInt1, e.EventData.HexInt2)
	}
	var b Exchange_Windows_EventLogs_Bitsadmin
	if err := unmarshalLine(`{"fileLength":"18446744073709551615","bytesTotal":18446744073709551615}`, &b); err != nil {
		t.Fatal(err)
	}
	if b.FileLength != "18446744073709551615" || b.BytesTotal != "18446744073709551615" {
		t.Errorf("got %q %q", b.FileLength, b.BytesTotal)
	}
}

func TestSRUMNetworkUsageUserAcceptsStringOrBool(t *testing.T) {
	for line, want := range map[string]string{`{"User":"DESKTOP\\joe"}`: `DESKTOP\joe`, `{"User":true}`: "true"} {
		var s Windows_Forensics_SRUM_NetworkUsage
		if err := unmarshalLine(line, &s); err != nil {
			t.Fatal(err)
		}
		if string(s.User) != want {
			t.Errorf("got %q, want %q", s.User, want)
		}
	}
}
