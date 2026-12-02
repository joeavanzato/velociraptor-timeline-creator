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
