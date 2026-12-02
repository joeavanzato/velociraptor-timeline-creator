package artifact_structs

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

// commonFields holds the well-known keys Velociraptor artifacts share, so every timeline row can fill the normalized
// columns without each parser mapping them. encoding/json matches keys case-insensitively ("Pid" also takes "PID"),
// and FlexString accepts any JSON type, so a mismatched shape never fails a row - it just leaves that column empty.
type commonFields struct {
	EventID        json.RawMessage `json:"EventID"` // a number, or {"Value": n} in raw evtx output
	Channel        FlexString      `json:"Channel"`
	Pid            FlexString      `json:"Pid"`
	ProcessID      FlexString      `json:"ProcessId"`
	Exe            FlexString      `json:"Exe"`
	Image          FlexString      `json:"Image"`
	NewProcessName FlexString      `json:"NewProcessName"`
	ProcessName    FlexString      `json:"ProcessName"`
	CommandLine    FlexString      `json:"CommandLine"`
	hashSet
	Hash           json.RawMessage `json:"Hash"`   // a string, or {"SHA256": ...}
	Hashes         json.RawMessage `json:"Hashes"` // {"SHA256": ...}
	LogonType      FlexString      `json:"LogonType"`
	TargetLogonID  FlexString      `json:"TargetLogonId"`
	LogonID        FlexString      `json:"LogonId"`
	SubjectLogonID FlexString      `json:"SubjectLogonId"`
	IPAddress      FlexString      `json:"IpAddress"`
	IPPort         FlexString      `json:"IpPort"`
	SourceIP       FlexString      `json:"SourceIP"`
	SourcePort     FlexString      `json:"SourcePort"`
	ClientAddress  FlexString      `json:"ClientAddress"`
	OSPath         FlexString      `json:"OSPath"`
	UnderOSPath    FlexString      `json:"_OSPath"`
	EventData      json.RawMessage `json:"EventData"`
	System         json.RawMessage `json:"System"`
}

type hashSet struct {
	SHA256 FlexString `json:"SHA256"`
	SHA1   FlexString `json:"SHA1"`
	MD5    FlexString `json:"MD5"`
}

func (h hashSet) best() string {
	return firstValue(hexDigest(string(h.SHA256)), hexDigest(string(h.SHA1)), hexDigest(string(h.MD5)))
}

// hexDigest keeps s only if it is an MD5/SHA1/SHA256/SHA512 hex digest - some artifacts use "Hash" for other things
func hexDigest(s string) string {
	s = strings.TrimSpace(s)
	switch len(s) {
	case 32, 40, 64, 128:
	default:
		return ""
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return ""
		}
	}
	return s
}

// parentDirectory returns the folder part of a Windows or POSIX path, including the trailing separator
func parentDirectory(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		return path[:i+1]
	}
	return path
}

// The event-log shapes: EventData carries the logon/process fields, System carries EventID and Channel
type commonEventData struct {
	ProcessID      FlexString `json:"ProcessId"`
	NewProcessName FlexString `json:"NewProcessName"`
	ProcessName    FlexString `json:"ProcessName"`
	CommandLine    FlexString `json:"CommandLine"`
	LogonType      FlexString `json:"LogonType"`
	TargetLogonID  FlexString `json:"TargetLogonId"`
	LogonID        FlexString `json:"LogonId"`
	SubjectLogonID FlexString `json:"SubjectLogonId"`
	IPAddress      FlexString `json:"IpAddress"`
	IPPort         FlexString `json:"IpPort"`
}

type commonSystem struct {
	EventID json.RawMessage `json:"EventID"`
	Channel FlexString      `json:"Channel"`
}

// Artifacts whose OSPath is the file an entry describes, not the file it was parsed from ($MFT, $J)
var osPathIsSubject = map[string]bool{
	"Windows.NTFS.MFT": true, "Windows.Timeline.MFT": true, "Windows.Forensics.Usn": true, "Windows.Carving.USN": true,
	"Custom.Windows.MFT": true, "DetectRaptor.Windows.Detection.MFT": true, "Exchange.Windows.NTFS.Timestomp": true,
}

// withCommonFields fills the normalized columns the parser left empty from well-known keys in the row's raw JSON.
// Parser-set values always win.
func withCommonFields(record vars.ShallowRecord, line string) vars.ShallowRecord {
	if !mayHaveCommonFields(line) {
		return normalizeSetFields(record) // no well-known keys - skip the second JSON decode (most SRUM rows, for example)
	}
	var c commonFields
	_ = unmarshalLine(line, &c) // a type mismatch only leaves that field empty
	var ed commonEventData
	var sys commonSystem
	if isObject(c.EventData) {
		_ = unmarshalNumbers(c.EventData, &ed)
	}
	if isObject(c.System) {
		_ = unmarshalNumbers(c.System, &sys)
	}

	fill(&record.EventID, eventIDValue(c.EventID), eventIDValue(sys.EventID))
	fill(&record.Channel, string(c.Channel), string(sys.Channel))
	fill(&record.ProcessPath, string(c.Exe), pathLike(string(c.Image)), pathLike(string(c.NewProcessName)),
		pathLike(string(ed.NewProcessName)), pathLike(string(c.ProcessName)), pathLike(string(ed.ProcessName)))
	fill(&record.PID, string(c.Pid), string(c.ProcessID), string(ed.ProcessID))
	fill(&record.CommandLine, string(c.CommandLine), string(ed.CommandLine))
	fill(&record.Hash, c.hashSet.best(), hashValue(c.Hash), hashValue(c.Hashes))
	fill(&record.LogonType, string(c.LogonType), string(ed.LogonType))
	fill(&record.LogonID, string(c.TargetLogonID), string(ed.TargetLogonID), string(c.LogonID), string(ed.LogonID),
		string(c.SubjectLogonID), string(ed.SubjectLogonID))
	fill(&record.SourceIP, string(c.IPAddress), string(ed.IPAddress), string(c.SourceIP), string(c.ClientAddress))
	fill(&record.SourcePort, string(c.IPPort), string(ed.IPPort), string(c.SourcePort))
	if !osPathIsSubject[record.Artifact] {
		fill(&record.EvidencePath, string(c.OSPath), string(c.UnderOSPath))
	}
	return record
}

// commonKeys are the lower-cased key names commonFields reads; a row containing none of them has nothing to fill.
var commonKeys = map[string]bool{"eventid": true, "channel": true, "pid": true, "processid": true, "exe": true, "image": true,
	"newprocessname": true, "processname": true, "commandline": true, "sha256": true, "sha1": true, "md5": true, "hash": true,
	"hashes": true, "logontype": true, "targetlogonid": true, "logonid": true, "subjectlogonid": true, "ipaddress": true,
	"ipport": true, "sourceip": true, "sourceport": true, "clientaddress": true, "ospath": true, "_ospath": true,
	"eventdata": true, "system": true}

const maxCommonKeyLen = 16

// mayHaveCommonFields scans the row once for JSON keys (a quoted string followed by ':') and reports whether any is a
// commonKeys name. Keys are lower-cased in a stack buffer, so the scan allocates nothing.
func mayHaveCommonFields(line string) bool {
	var buf [maxCommonKeyLen]byte
	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}
		j := i + 1
		for j < len(line) && line[j] != '"' {
			if line[j] == '\\' { // skip the escaped character
				j++
			}
			j++
		}
		if j >= len(line) {
			return false
		}
		k := j + 1
		for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
			k++
		}
		if n := j - i - 1; k < len(line) && line[k] == ':' && n <= maxCommonKeyLen {
			for x := 0; x < n; x++ {
				c := line[i+1+x]
				if 'A' <= c && c <= 'Z' {
					c += 'a' - 'A'
				}
				buf[x] = c
			}
			if commonKeys[string(buf[:n])] {
				return true
			}
		}
		i = j
	}
	return false
}

// normalizeSetFields applies the placeholder/list cleanup to columns the parser set itself
func normalizeSetFields(record vars.ShallowRecord) vars.ShallowRecord {
	for _, field := range []*string{&record.EventID, &record.Channel, &record.ProcessPath, &record.PID, &record.CommandLine,
		&record.Hash, &record.LogonType, &record.LogonID, &record.SourceIP, &record.SourcePort, &record.EvidencePath} {
		*field = normalizeValue(*field)
	}
	return record
}

// fill sets *dst to the first meaningful candidate, unless the parser already set it
func fill(dst *string, candidates ...string) {
	*dst = normalizeValue(*dst) // parser-set placeholders like "-" count as empty too
	if *dst == "" {
		*dst = firstValue(candidates...)
	}
}

// firstValue returns the first candidate that carries a value, normalized: "-", "N/A" and empty lists count as empty,
// and lists like [3, 3] or ["a","b","a"] become their unique values joined ("3", "a, b").
func firstValue(candidates ...string) string {
	for _, candidate := range candidates {
		if value := normalizeValue(candidate); value != "" {
			return value
		}
	}
	return ""
}

func normalizeValue(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		var items []FlexString
		if unmarshalNumbers([]byte(s), &items) != nil {
			return s
		}
		parts := make([]string, 0, len(items))
		for _, item := range items {
			parts = append(parts, string(item))
		}
		return JoinUnique(parts)
	}
	switch s {
	case "-", "N/A", "null", "{}":
		return ""
	}
	return s
}

// JoinUnique joins the distinct meaningful values in order, e.g. [X$, X$] -> "X$" and [EU.LOCAL, EU] -> "EU.LOCAL, EU"
func JoinUnique(values []string) string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || v == "-" || v == "N/A" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return strings.Join(out, ", ")
}

// pathLike keeps a process "name" only when it is a path - bare names and placeholders are not process paths
func pathLike(s string) string {
	if strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{") || !strings.ContainsAny(s, `\/`) {
		return ""
	}
	return s
}

func eventIDValue(raw json.RawMessage) string {
	if isObject(raw) {
		var wrapped struct {
			Value FlexString `json:"Value"`
		}
		_ = unmarshalNumbers(raw, &wrapped)
		return string(wrapped.Value)
	}
	var v FlexString
	_ = unmarshalNumbers(raw, &v)
	return string(v)
}

func hashValue(raw json.RawMessage) string {
	if isObject(raw) {
		var h hashSet
		_ = unmarshalNumbers(raw, &h)
		return h.best()
	}
	var v FlexString
	_ = unmarshalNumbers(raw, &v)
	return hexDigest(string(v))
}

func isObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// mftTimestampDesc reads which timestamp a Windows.Timeline.MFT row carries from its message, e.g.
// "MFTEntry:5 $STANDARD_INFORMATION (0x10) LastModified time" - the artifact emits one row per $SI/$FN timestamp.
func mftTimestampDesc(message string) string {
	switch {
	case strings.Contains(message, "LastRecordChange"):
		return "Entry Modified"
	case strings.Contains(message, "LastModified"):
		return "Modified"
	case strings.Contains(message, "LastAccess"):
		return "Accessed"
	case strings.Contains(message, "Created"):
		return "Created"
	}
	return ""
}

// prefetchTimestampDesc: Windows.Timeline.Prefetch emits one row per run time, plus one "Evidence of Execution (Btime)"
// row carrying the prefetch file's creation time
func prefetchTimestampDesc(message string) string {
	if strings.Contains(message, "(Btime)") {
		return "Created"
	}
	return "Executed"
}
