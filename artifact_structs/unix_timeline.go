package artifact_structs

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
)

// rowMapper turns one JSONL row into zero or more timeline records. The driver fills Computer and Artifact and runs
// withCommonFields, so a mapper only sets what is specific to its artifact.
type rowMapper func(line string) ([]vars.ShallowRecord, error)

// unixTimelineMappers holds the Linux/macOS parsers, keyed by artifact name, or "artifact/source" for artifacts whose
// named sources differ in shape. Exchange artifacts are keyed by their base name: the server adds "Exchange.".
// All are timeline-only - -artifactdump uses the generic dump, which keeps every field.
var unixTimelineMappers = map[string]rowMapper{}

func lookupUnixMapper(artifact string, source string) (rowMapper, bool) {
	base := strings.TrimPrefix(artifact, "Exchange.")
	if m, ok := unixTimelineMappers[base+"/"+source]; ok {
		return m, true
	}
	m, ok := unixTimelineMappers[base]
	return m, ok
}

// HasUnixTimelineParser reports whether artifact has a Linux/macOS timeline parser for at least one of its sources.
func HasUnixTimelineParser(artifact string) bool {
	base := strings.TrimPrefix(artifact, "Exchange.")
	for key := range unixTimelineMappers {
		if key == base || strings.HasPrefix(key, base+"/") {
			return true
		}
	}
	return false
}

// ProcessUnixTimeline runs the Linux/macOS parser registered for artifact/source; rows of other sources are ignored.
func ProcessUnixTimeline(artifactName string, source string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, logger zerolog.Logger) {
	mapper, ok := lookupUnixMapper(artifactName, source)
	if !ok {
		return
	}
	for _, line := range inputLines {
		records, err := mapper(line)
		if err != nil {
			logger.Error().Msgf("%v: %v", artifactName, err)
			continue
		}
		for _, record := range records {
			record.Computer = clientIdentifier
			record.Artifact = artifactName
			channel, eventID := record.Channel, record.EventID
			record = withCommonFields(record, line)
			// Event-log columns come only from the parser: a "Channel" key here is e.g. a snap's release channel
			record.Channel, record.EventID = channel, eventID
			if record.EvidencePath == record.SourceFile {
				record.EvidencePath = "" // OSPath was the file the row is about, already in Source File
			}
			outputChannel <- record.StringArray()
		}
	}
}

// decodeAs is the common mapper shape: decode the row into T, then map it.
func decodeAs[T any](mapRow func(T) []vars.ShallowRecord) rowMapper {
	return func(line string) ([]vars.ShallowRecord, error) {
		var row T
		if err := unmarshalLine(line, &row); err != nil {
			return nil, err
		}
		return mapRow(row), nil
	}
}

// parseTime reads the timestamp shapes Linux/macOS artifacts emit: RFC 3339, zone-less "YYYY-MM-DD HH:MM:SS" (taken
// as UTC), and epoch numbers in seconds, milliseconds or microseconds (scale picked by magnitude). Anything else,
// including an empty value, gives the zero time, which the writer renders blank.
func parseTime(s string) time.Time {
	s = strings.Join(strings.Fields(s), " ") // APT history writes two spaces between date and time
	if s == "" || s == "0" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return epochTime(f)
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999 -0700", "01-02-2006 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// epochTime scales an epoch number by magnitude: seconds until ~year 5138, then milliseconds, then microseconds.
func epochTime(f float64) time.Time {
	switch {
	case f <= 0:
		return time.Time{}
	case f < 1e11:
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC()
	case f < 1e14:
		return time.UnixMilli(int64(f)).UTC()
	default:
		return time.UnixMicro(int64(f)).UTC()
	}
}

// metadata joins "Key: value" pairs, skipping empty values and flattening newlines.
func metadata(pairs ...string) string {
	parts := make([]string, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		if v := singleLine(pairs[i+1]); v != "" && v != "null" {
			parts = append(parts, pairs[i]+": "+v)
		}
	}
	return strings.Join(parts, ", ")
}

// urlHost returns the host part of a URL, or "" when s has no scheme.
func urlHost(s string) string {
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, "?")
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	return host
}

// fileTimes emits one record per distinct MACB time of a file, labelled like Plaso does ("Modified", "Accessed"...),
// with times shared by several fields merged into one row ("Modified, Changed").
func fileTimes(base vars.ShallowRecord, times ...string) []vars.ShallowRecord {
	labels := []string{"Modified", "Accessed", "Changed", "Born"}
	pairs := make([]string, 0, 2*len(times))
	for i, t := range times {
		if i < len(labels) {
			pairs = append(pairs, labels[i], t)
		}
	}
	return distinctTimes(base, pairs...)
}

// distinctTimes takes (label, timestamp) pairs and emits one copy of base per distinct valid time, merging the labels
// of times that coincide ("Task Created, Task Last Run"). Unset or unparseable times are skipped.
func distinctTimes(base vars.ShallowRecord, pairs ...string) []vars.ShallowRecord {
	order := make([]time.Time, 0, len(pairs)/2)
	merged := map[time.Time][]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		t := parseTime(pairs[i+1])
		if vars.FormatTimestamp(t) == "" {
			continue
		}
		t = t.UTC()
		if _, seen := merged[t]; !seen {
			order = append(order, t)
		}
		if !contains(merged[t], pairs[i]) {
			merged[t] = append(merged[t], pairs[i])
		}
	}
	records := make([]vars.ShallowRecord, 0, len(order))
	for _, t := range order {
		record := base
		record.Timestamp = t
		record.TimestampDesc = strings.Join(merged[t], ", ")
		records = append(records, record)
	}
	return records
}
