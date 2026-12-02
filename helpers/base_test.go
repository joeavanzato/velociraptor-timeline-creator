package helpers

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/rs/zerolog"
)

// Distinct rows must never be deduplicated as each other, exact duplicates must be, and nothing is lost across flushes.
func TestListenOnWriteChannelDedupe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.csv")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	c := make(chan []string)
	var wg sync.WaitGroup
	wg.Add(1)
	go ListenOnWriteChannel(c, csv.NewWriter(f), zerolog.Nop(), f, 1, &wg) // tiny buffer forces many flushes
	c <- []string{"a b", "c"}
	c <- []string{"a", "b c"} // fmt.Sprint-based hashing treated this as a duplicate of the row above
	c <- []string{"a b", "c"} // real duplicate
	c <- []string{"x", "y"}
	c <- []string{"z", ""}
	close(c)
	wg.Wait()

	rf, _ := os.Open(path)
	defer rf.Close()
	rows, err := csv.NewReader(rf).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("want 4 unique rows, got %v %v", rows, err)
	}
}

// Timestamps render as fixed-width ISO 8601 UTC; unset times (zero, FILETIME and Unix epochs) render blank.
func TestNormalizeTimestamp(t *testing.T) {
	for in, want := range map[string]string{
		"2025-02-24 00:48:32 -0500 EDT":                        "2025-02-24T05:48:32.0000000Z", // local zone converted to UTC
		"2026-12-02 09:42:44.8758189 -0500 EST m=+0.024499601": "2026-12-02T14:42:44.8758189Z", // time.Now() monotonic suffix
		"2025-02-24 05:48:32.123 +0000 UTC":                    "2025-02-24T05:48:32.1230000Z",
		"2025-01-01T00:00:02Z":                                 "2025-01-01T00:00:02.0000000Z",
		"0001-01-01 00:00:00 +0000 UTC":                        "",
		"1601-01-01 00:00:00 +0000 UTC":                        "",
		"1970-01-01 00:00:00 +0000 UTC":                        "",
		"":                                                     "",
		"not a time":                                           "not a time",
	} {
		if got := NormalizeTimestamp(in); got != want {
			t.Errorf("NormalizeTimestamp(%q) = %q, want %q", in, got, want)
		}
	}
}
