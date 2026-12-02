package artifact_structs

import (
	"testing"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

func TestParseTime(t *testing.T) {
	cases := map[string]string{
		"2024-03-01T10:22:33.123456789Z": "2024-03-01T10:22:33.1234567Z",
		"2024-03-01T10:22:33+02:00":      "2024-03-01T08:22:33.0000000Z",
		"2023-05-10  12:34:56":           "2023-05-10T12:34:56.0000000Z", // APT history: two spaces, no zone
		"2024-03-01 10:22:33":            "2024-03-01T10:22:33.0000000Z", // SQLite datetime()
		"1700000000":                     "2023-11-14T22:13:20.0000000Z", // epoch seconds
		"1700000000.5":                   "2023-11-14T22:13:20.5000000Z",
		"1700000000000":                  "2023-11-14T22:13:20.0000000Z", // milliseconds
		"1700000000000000":               "2023-11-14T22:13:20.0000000Z", // microseconds (PRTime, journal)
		"0001-01-01T00:00:00Z":           "",
		"1970-01-01T00:00:00Z":           "",
		"0":                              "",
		"":                               "",
		"Mar  1 10:22:33":                "", // no year - refuse rather than guess
	}
	for in, want := range cases {
		if got := vars.FormatTimestamp(parseTime(in)); got != want {
			t.Errorf("parseTime(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUrlHost(t *testing.T) {
	for in, want := range map[string]string{"https://user@evil.example.com:8443/a?b": "evil.example.com:8443", "file:///Users/x": "", "no-scheme": ""} {
		if got := urlHost(in); got != want {
			t.Errorf("urlHost(%q) = %q, want %q", in, got, want)
		}
	}
}
