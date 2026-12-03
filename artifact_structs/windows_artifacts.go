package artifact_structs

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

// Windows timeline parsers for current built-in artifacts that the older per-file parsers don't cover. They use the
// same table-driven dispatch as the Linux/macOS parsers (see unix_timeline.go): keyed by "artifact" or
// "artifact/source", timeline-only. Column names come from real collection output.
func init() {
	for key, mapper := range map[string]rowMapper{
		"Windows.Forensics.Amcache/InventoryApplicationFile": decodeAs(mapAmcacheInventoryApp),
		"Windows.Forensics.BITS/Files":                       decodeAs(mapBITSFile),
		"Windows.Forensics.BITS/Jobs":                        decodeAs(mapBITSJob),
		"Windows.Forensics.JumpLists":                        decodeAs(mapJumpList),
		"Windows.Forensics.MPLog/Blocks":                     decodeAs(mapMPLogBlock),
		"Windows.Forensics.MPLog/Lines":                      decodeAs(mapMPLogLine),
		"Windows.Forensics.NotepadParser/TabState":           decodeAs(mapNotepadTabState),
		"Windows.Forensics.NotepadParser/WindowState":        decodeAs(mapNotepadWindowState),
		"Windows.Forensics.Prefetch":                         decodeAs(mapPrefetch),
		"Windows.NTFS.ADSHunter":                             decodeAs(mapADSHunter),
		"Windows.NTFS.I30/AnalyzeI30":                        decodeAs(mapI30),
		"Windows.Registry.Hunter/Results":                    decodeAs(mapRegistryHunter),
		"Windows.Registry.TaskCache":                         decodeAs(mapTaskCache),
		"Windows.Sys.AppcompatShims":                         decodeAs(mapAppcompatShim),
		"Windows.System.AppCompatPCAExtend/AppLaunchDic":     decodeAs(mapPCAAppLaunch),
		"Windows.System.AppCompatPCAExtend/GeneralDB":        decodeAs(mapPCAGeneralDB),
		"Windows.Triage.Targets/Uploads":                     decodeAs(mapTriageUpload),
	} {
		unixTimelineMappers[key] = mapper
	}
}

// nonTimelineSources are artifact sources that describe the collection itself (rules, globs, path remapping) rather
// than evidence, so there is nothing to put on a timeline.
var nonTimelineSources = map[string]bool{
	"Windows.Registry.Hunter/Globs":      true,
	"Windows.Registry.Hunter/Remapping":  true,
	"Windows.Registry.Hunter/Rules":      true,
	"Windows.Triage.Targets/SearchGlobs": true,
	// Same files as Uploads (plus any too large to upload), minus the hashes - parsing both doubles every row.
	"Windows.Triage.Targets/All_Matches_Metadata": true,
}

// HasNoTimelineData reports whether artifact/source is known to hold collection settings, not evidence.
func HasNoTimelineData(artifact string, source string) bool {
	return nonTimelineSources[strings.TrimPrefix(artifact, "Exchange.")+"/"+source]
}

// flatMetadata renders an object's scalar fields as sorted "Key: value" pairs; nested objects and the keys in skip
// are left out.
func flatMetadata(m map[string]FlexString, skip ...string) string {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if !strings.HasPrefix(string(v), "{") && !contains(skip, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	pairs := make([]string, 0, 2*len(keys))
	for _, k := range keys {
		pairs = append(pairs, k, string(m[k]))
	}
	return metadata(pairs...)
}

// filetimeTime converts a decimal FILETIME (100ns ticks since 1601) to a time; anything else gives the zero time.
func filetimeTime(s string) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(0, 0).UTC().Add(time.Duration(n-116444736000000000) * 100)
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// Windows.Forensics.Amcache/InventoryApplicationFile - Timestamp is the entry's registry key last write
type amcacheInventoryApp struct {
	Timestamp           FlexString `json:"Timestamp"`
	Name                FlexString `json:"Name"`
	ProductName         FlexString `json:"ProductName"`
	ProductVersion      FlexString `json:"ProductVersion"`
	Publisher           FlexString `json:"Publisher"`
	Size                FlexString `json:"Size"`
	SHA1                FlexString `json:"SHA1"`
	FullPath            FlexString `json:"FullPath"`
	OriginalFileName    FlexString `json:"OriginalFileName"`
	BinaryType          FlexString `json:"BinaryType"`
	LinkDate            FlexString `json:"LinkDate"`
	AppxPackageFullName FlexString `json:"AppxPackageFullName"`
}

func mapAmcacheInventoryApp(a amcacheInventoryApp) []vars.ShallowRecord {
	path := firstValue(string(a.FullPath), string(a.Name))
	if path == "" {
		return nil // key with no file values: nothing to say
	}
	// Amcache stores SHA1 with four leading zeros
	sha1 := string(a.SHA1)
	if len(sha1) == 44 && strings.HasPrefix(sha1, "0000") {
		sha1 = sha1[4:]
	}
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Timestamp)),
		TimestampDesc:    "Amcache Entry Modified",
		EventType:        "Amcache Execution",
		EventDescription: path,
		ProcessPath:      path,
		Hash:             hexDigest(sha1),
		MetaData: metadata("Name", string(a.Name), "Product", string(a.ProductName), "Version", string(a.ProductVersion),
			"Publisher", string(a.Publisher), "Size", string(a.Size), "OriginalFileName", string(a.OriginalFileName),
			"BinaryType", string(a.BinaryType), "LinkDate", string(a.LinkDate), "Appx", string(a.AppxPackageFullName)),
	}}
}

// Windows.Forensics.BITS/Files - one file of a BITS transfer, from qmgr.db
type bitsFile struct {
	SourceURL        string     `json:"SourceURL"`
	DestFile         string     `json:"DestFile"`
	TmpFile          string     `json:"TmpFile"`
	DownloadByteSize FlexString `json:"DownloadByteSize"`
	TransferByteSize FlexString `json:"TransferByteSize"`
	CreationTime     FlexString `json:"CreationTime"`
}

func mapBITSFile(b bitsFile) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(b.CreationTime)),
		TimestampDesc:    "BITS File Created",
		EventType:        "BITS Transfer",
		EventDescription: b.SourceURL + " -> " + b.DestFile,
		DestinationHost:  urlHost(b.SourceURL),
		SourceFile:       b.DestFile,
		MetaData: metadata("URL", b.SourceURL, "TmpFile", b.TmpFile, "DownloadSize", string(b.DownloadByteSize),
			"Transferred", string(b.TransferByteSize)),
	}}
}

// Windows.Forensics.BITS/Jobs - a BITS job; NotifyCommand runs when the job finishes, a known persistence trick
type bitsJob struct {
	JobID            string     `json:"JobId"`
	JobName          string     `json:"JobName"`
	Description      string     `json:"Description"`
	Type             string     `json:"Type"`
	State            string     `json:"State"`
	Priority         string     `json:"Priority"`
	NotifyCommand    string     `json:"NotifyCommand"`
	NotifyArguments  string     `json:"NotifyArguments"`
	OwnerSID         string     `json:"OwnerSID"`
	Owner            string     `json:"Owner"`
	CreationTime     FlexString `json:"CreationTime"`
	ModificationTime FlexString `json:"ModificationTime"`
	ErrorCount       FlexString `json:"ErrorCount"`
}

func mapBITSJob(b bitsJob) []vars.ShallowRecord {
	return distinctTimes(vars.ShallowRecord{
		EventType:        "BITS Job",
		EventDescription: strings.TrimSuffix(b.JobName+" ("+b.Type+", "+b.State+")", " (, )"),
		SourceUser:       firstValue(b.Owner, b.OwnerSID),
		ProcessPath:      b.NotifyCommand,
		CommandLine:      strings.TrimSpace(b.NotifyCommand + " " + b.NotifyArguments),
		MetaData: metadata("JobId", b.JobID, "Description", b.Description, "Priority", b.Priority, "OwnerSID", b.OwnerSID,
			"Errors", string(b.ErrorCount)),
	}, "BITS Job Created", string(b.CreationTime), "BITS Job Modified", string(b.ModificationTime))
}

// Windows.Forensics.JumpLists - an automatic destinations entry; the times are the target file's, from the link
type jumpList struct {
	AutomaticDestinationsPath string     `json:"AutomaticDestinationsPath"`
	ApplicationID             string     `json:"ApplicationId"`
	Application               string     `json:"Application"`
	LinkTarget                string     `json:"LinkTarget"`
	FileSize                  FlexString `json:"FileSize"`
	CreationTime              FlexString `json:"CreationTime"`
	AccessTime                FlexString `json:"AccessTime"`
	WriteTime                 FlexString `json:"WriteTime"`
	StringData                struct {
		Arguments  FlexString `json:"Arguments"`
		WorkingDir FlexString `json:"WorkingDir"`
	} `json:"_StringData"`
	ExtraData struct {
		TrackerData struct {
			MachineID string `json:"MachineID"`
		} `json:"TrackerData"`
	} `json:"_ExtraData"`
}

func mapJumpList(j jumpList) []vars.ShallowRecord {
	return distinctTimes(vars.ShallowRecord{
		EventType:        "JumpList Entry",
		EventDescription: strings.TrimPrefix(j.Application+": "+j.LinkTarget, ": "),
		SourceHost:       j.ExtraData.TrackerData.MachineID,
		SourceFile:       j.LinkTarget,
		EvidencePath:     j.AutomaticDestinationsPath,
		MetaData: metadata("Application", j.Application, "AppId", j.ApplicationID, "Arguments", string(j.StringData.Arguments),
			"WorkingDir", string(j.StringData.WorkingDir), "FileSize", string(j.FileSize)),
	}, "Target Created", string(j.CreationTime), "Target Accessed", string(j.AccessTime), "Target Modified", string(j.WriteTime))
}

// Windows.Forensics.MPLog/Blocks - multi-line Defender log blocks (BMTelemetry, detections...); fields vary by Type
type mpLogBlock struct {
	Type   string                `json:"Type"`
	Fields map[string]FlexString `json:"Fields"`
}

func mapMPLogBlock(b mpLogBlock) []vars.ShallowRecord {
	f := b.Fields
	t := parseTime(string(f["CreationTime"]))
	if t.IsZero() {
		t = filetimeTime(string(f["ProcessCreationTime"]))
	}
	image := string(f["ImagePath"])
	return []vars.ShallowRecord{{
		Timestamp:        t,
		TimestampDesc:    "Event Logged",
		EventType:        "Defender MPLog " + b.Type,
		EventDescription: strings.TrimSuffix(b.Type+": "+image, ": "),
		ProcessPath:      image,
		PID:              string(f["ProcessID"]),
		MetaData:         flatMetadata(f, "CreationTime", "ImagePath", "ProcessID"),
	}}
}

// Windows.Forensics.MPLog/Lines - single Defender log lines the artifact recognised, with parsed Details
type mpLogLine struct {
	Timestamp FlexString            `json:"Timestamp"`
	Type      string                `json:"Type"`
	Details   map[string]FlexString `json:"Details"`
	Line      string                `json:"Line"`
}

func mapMPLogLine(l mpLogLine) []vars.ShallowRecord {
	text := singleLine(l.Line)
	if _, rest, ok := strings.Cut(text, " "); ok && strings.HasPrefix(text, string(l.Timestamp)[:min(10, len(l.Timestamp))]) {
		text = rest // drop the line's own timestamp prefix
	}
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(l.Timestamp)),
		TimestampDesc:    "Event Logged",
		EventType:        "Defender MPLog " + l.Type,
		EventDescription: text,
		ProcessPath:      firstValue(pathLike(string(l.Details["Path"])), string(l.Details["ProcessImageName"])),
		PID:              string(l.Details["Pid"]),
		MetaData:         flatMetadata(l.Details),
	}}
}

// Windows.Forensics.NotepadParser/TabState - a Notepad tab; Content holds unsaved text, EditedFile the saved file
type notepadTabState struct {
	OSPath         string     `json:"OSPath"`
	Mtime          FlexString `json:"Mtime"`
	Size           FlexString `json:"Size"`
	EditedFile     FlexString `json:"EditedFile"`
	EditTimestamp  FlexString `json:"EditTimestamp"`
	Content        FlexString `json:"Content"`
	UnsavedBuffers FlexString `json:"UnsavedBuffers"`
}

func mapNotepadTabState(n notepadTabState) []vars.ShallowRecord {
	return distinctTimes(vars.ShallowRecord{
		EventType:        "Notepad Tab",
		EventDescription: firstValue(string(n.EditedFile), "Unsaved tab"),
		SourceFile:       string(n.EditedFile),
		EvidencePath:     n.OSPath,
		MetaData: metadata("Content", truncate(string(n.Content), 500), "UnsavedBuffers", truncate(string(n.UnsavedBuffers), 500),
			"Size", string(n.Size)),
	}, "TabState Modified", string(n.Mtime), "Edited File Timestamp", string(n.EditTimestamp))
}

// Windows.Forensics.NotepadParser/WindowState - which tabs a Notepad window had open
type notepadWindowState struct {
	OSPath    string     `json:"OSPath"`
	Mtime     FlexString `json:"Mtime"`
	Tabs      FlexString `json:"Tabs"`
	ActiveTab FlexString `json:"ActiveTab"`
}

func mapNotepadWindowState(n notepadWindowState) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(n.Mtime)),
		TimestampDesc:    "WindowState Modified",
		EventType:        "Notepad Window",
		EventDescription: "Notepad window state",
		EvidencePath:     n.OSPath,
		MetaData:         metadata("Tabs", normalizeValue(string(n.Tabs)), "ActiveTab", string(n.ActiveTab)),
	}}
}

// Windows.Forensics.Prefetch - one record per recorded run, plus the prefetch file's creation (~first run)
type prefetch struct {
	Executable        string     `json:"Executable"`
	Hash              FlexString `json:"Hash"`
	Version           FlexString `json:"Version"`
	LastRunTimes      []string   `json:"LastRunTimes"`
	RunCount          FlexString `json:"RunCount"`
	ExecutablePath    string     `json:"ExecutablePath"`
	ExecutableDosPath string     `json:"ExecutableDosPath"`
	PrefetchFileName  string     `json:"PrefetchFileName"`
	CreationTime      FlexString `json:"CreationTime"`
}

func mapPrefetch(p prefetch) []vars.ShallowRecord {
	pairs := make([]string, 0, 2*len(p.LastRunTimes)+2)
	for _, t := range p.LastRunTimes {
		pairs = append(pairs, "Executed", t)
	}
	pairs = append(pairs, "Prefetch Created", string(p.CreationTime))
	return distinctTimes(vars.ShallowRecord{
		EventType:        "Prefetch Execution",
		EventDescription: p.Executable + " (run count " + string(p.RunCount) + ")",
		ProcessPath:      firstValue(pathLike(p.ExecutableDosPath), p.ExecutablePath, p.Executable),
		MetaData: metadata("RunCount", string(p.RunCount), "PrefetchHash", string(p.Hash), "Version", string(p.Version),
			"PrefetchFile", p.PrefetchFileName),
	}, pairs...)
}

// Windows.NTFS.ADSHunter - alternate data streams; Zone.Identifier content carries the download URL
type adsHunter struct {
	OSPath           string     `json:"OSPath"`
	AdsName          string     `json:"AdsName"`
	Inode            string     `json:"Inode"`
	Size             FlexString `json:"Size"`
	HostObject       string     `json:"HostObject"`
	HostTimestampsSI struct {
		Mtime FlexString `json:"Mtime"`
		Atime FlexString `json:"Atime"`
		Ctime FlexString `json:"Ctime"`
		Btime FlexString `json:"Btime"`
	} `json:"HostTimestampsSI"`
	AdsContent FlexString `json:"AdsContent"`
}

func mapADSHunter(a adsHunter) []vars.ShallowRecord {
	content := strings.ReplaceAll(string(a.AdsContent), "\x00", "")
	host := ""
	for _, line := range strings.Split(content, "\n") {
		if url, ok := strings.CutPrefix(strings.TrimSpace(line), "HostUrl="); ok {
			host = urlHost(url)
		}
	}
	t := a.HostTimestampsSI
	return fileTimes(vars.ShallowRecord{
		EventType:        "Alternate Data Stream",
		EventDescription: a.AdsName + " on " + a.HostObject,
		DestinationHost:  host,
		SourceFile:       a.OSPath, // the stream itself: host file plus ":name"
		MetaData:         metadata("Content", truncate(content, 500), "Size", string(a.Size), "Inode", a.Inode),
	}, string(t.Mtime), string(t.Atime), string(t.Ctime), string(t.Btime))
}

// Windows.NTFS.I30/AnalyzeI30 - directory index entries, including deleted ones recovered from slack
type i30Entry struct {
	OSPath      string     `json:"OSPath"`
	Name        string     `json:"Name"`
	NameType    string     `json:"NameType"`
	Size        FlexString `json:"Size"`
	IsSlack     FlexString `json:"IsSlack"`
	SlackOffset FlexString `json:"SlackOffset"`
	Mtime       FlexString `json:"Mtime"`
	Atime       FlexString `json:"Atime"`
	Ctime       FlexString `json:"Ctime"`
	Btime       FlexString `json:"Btime"`
	MFTId       FlexString `json:"MFTId"`
}

func mapI30(e i30Entry) []vars.ShallowRecord {
	description := "I30 entry"
	if strings.EqualFold(string(e.IsSlack), "true") {
		description = "I30 slack entry (possibly deleted)"
	}
	path := strings.TrimSuffix(e.OSPath, `\`) + `\` + e.Name
	return fileTimes(vars.ShallowRecord{
		EventType:        "NTFS I30 Entry",
		EventDescription: description + ": " + path,
		SourceFile:       path,
		MetaData: metadata("Size", string(e.Size), "MFTId", string(e.MFTId), "NameType", e.NameType,
			"SlackOffset", string(e.SlackOffset)),
	}, string(e.Mtime), string(e.Atime), string(e.Ctime), string(e.Btime))
}

// Windows.Registry.Hunter/Results - one rule hit; Mtime is the key's last write
type registryHunterResult struct {
	Description string                `json:"Description"`
	Category    string                `json:"Category"`
	OSPath      string                `json:"OSPath"`
	Mtime       FlexString            `json:"Mtime"`
	RawData     FlexString            `json:"_RawData"`
	Details     map[string]FlexString `json:"Details"`
}

func mapRegistryHunter(r registryHunterResult) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(r.Mtime)),
		TimestampDesc:    "Key Last Modified",
		EventType:        "Registry Hunter - " + r.Category,
		EventDescription: r.Description,
		SourceFile:       r.OSPath, // the key or value the hit is about
		MetaData:         truncate(metadata("Data", string(r.RawData))+", "+flatMetadata(r.Details), 2000),
	}}
}

// Windows.Registry.TaskCache - scheduled tasks from the registry TaskCache, including ones missing their XML
type taskCache struct {
	TaskName     string     `json:"TaskName"`
	ID           string     `json:"Id"`
	TriggerGroup string     `json:"TriggerGroup"`
	Author       FlexString `json:"Author"`
	Actions      []struct {
		Type      string     `json:"Type"`
		Command   FlexString `json:"Command"`
		Arguments FlexString `json:"Arguments"`
		ClassID   FlexString `json:"ClassId"`
	} `json:"Actions"`
	Created           FlexString `json:"Created"`
	LastRun           FlexString `json:"LastRun"`
	LastSuccessfulRun FlexString `json:"LastSuccessfulRun"`
	LastResult        FlexString `json:"LastResult"`
	SDMissing         FlexString `json:"SDMissing"`
	TreeMissing       FlexString `json:"TreeMissing"`
	TaskMissing       FlexString `json:"TaskMissing"`
	XMLMissing        FlexString `json:"XmlMissing"`
}

func mapTaskCache(t taskCache) []vars.ShallowRecord {
	var path string
	commands := make([]string, 0, len(t.Actions))
	for _, a := range t.Actions {
		if cmd := strings.TrimSpace(string(a.Command) + " " + string(a.Arguments)); cmd != "" {
			commands = append(commands, cmd)
			path = firstValue(path, string(a.Command))
		} else if a.ClassID != "" {
			commands = append(commands, "COM "+string(a.ClassID))
		}
	}
	missing := []string{}
	for name, v := range map[string]FlexString{"SD": t.SDMissing, "Tree": t.TreeMissing, "Task": t.TaskMissing, "XML": t.XMLMissing} {
		if strings.EqualFold(string(v), "true") {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return distinctTimes(vars.ShallowRecord{
		EventType:        "Scheduled Task (TaskCache)",
		EventDescription: t.TaskName,
		ProcessPath:      path,
		CommandLine:      strings.Join(commands, " | "),
		MetaData: metadata("Id", t.ID, "Trigger", t.TriggerGroup, "Author", string(t.Author), "LastResult", string(t.LastResult),
			"Missing", strings.Join(missing, ", ")),
	}, "Task Created", string(t.Created), "Task Last Run", string(t.LastRun), "Task Last Successful Run", string(t.LastSuccessfulRun))
}

// Windows.Sys.AppcompatShims - installed shim databases, a persistence and defence-evasion vector
type appcompatShim struct {
	Executable               string     `json:"Executable"`
	DatabasePath             string     `json:"DatabasePath"`
	DatabaseDescription      string     `json:"DatabaseDescription"`
	DatabaseInstallTimeStamp FlexString `json:"DatabaseInstallTimeStamp"`
	SdbGUID                  string     `json:"SdbGUID"`
}

func mapAppcompatShim(s appcompatShim) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(s.DatabaseInstallTimeStamp)),
		TimestampDesc:    "Shim Database Installed",
		EventType:        "AppCompat Shim",
		EventDescription: "Shim for " + s.Executable,
		ProcessPath:      s.Executable,
		SourceFile:       s.DatabasePath,
		MetaData:         metadata("Database", s.DatabaseDescription, "GUID", s.SdbGUID),
	}}
}

// Windows.System.AppCompatPCAExtend/AppLaunchDic - Program Compatibility Assistant launch dictionary (Win11 22H2+)
type pcaAppLaunch struct {
	SourceFile   string     `json:"SourceFile"`
	ExePath      string     `json:"ExePath"`
	LastExecuted FlexString `json:"LastExecuted"`
}

func mapPCAAppLaunch(p pcaAppLaunch) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(p.LastExecuted)),
		TimestampDesc:    "Last Executed",
		EventType:        "PCA Execution",
		EventDescription: p.ExePath,
		ProcessPath:      p.ExePath,
		EvidencePath:     p.SourceFile,
	}}
}

// Windows.System.AppCompatPCAExtend/GeneralDB - PCA general database: abnormal exits, compatibility events
type pcaGeneralDB struct {
	SourceFile       string     `json:"SourceFile"`
	RuntimeTimestamp FlexString `json:"RuntimeTimestamp"`
	RunStatusLabel   string     `json:"RunStatusLabel"`
	ExePath          string     `json:"ExePath"`
	Description      string     `json:"Description"`
	Vendor           string     `json:"Vendor"`
	FileVersion      string     `json:"FileVersion"`
	ProgramID        string     `json:"ProgramID"`
	Status           string     `json:"Status"`
}

func mapPCAGeneralDB(p pcaGeneralDB) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(p.RuntimeTimestamp)),
		TimestampDesc:    "Executed",
		EventType:        "PCA Execution",
		EventDescription: strings.TrimSuffix(p.ExePath+": "+firstValue(p.Status, p.RunStatusLabel), ": "),
		ProcessPath:      p.ExePath,
		EvidencePath:     p.SourceFile,
		MetaData: metadata("RunStatus", p.RunStatusLabel, "Description", p.Description, "Vendor", p.Vendor,
			"FileVersion", p.FileVersion, "ProgramID", p.ProgramID),
	}}
}

// Windows.Triage.Targets/Uploads - files the triage collection copied, with their MACB times and hashes
type triageUpload struct {
	SourceFile   string     `json:"SourceFile"`
	FileSize     FlexString `json:"FileSize"`
	Created      FlexString `json:"Created"`
	Changed      FlexString `json:"Changed"`
	Modified     FlexString `json:"Modified"`
	LastAccessed FlexString `json:"LastAccessed"`
	Upload       struct {
		SHA256 FlexString `json:"sha256"`
		MD5    FlexString `json:"md5"`
	} `json:"Upload"`
}

func mapTriageUpload(u triageUpload) []vars.ShallowRecord {
	return fileTimes(vars.ShallowRecord{
		EventType:        "Triage Collected File",
		EventDescription: u.SourceFile,
		SourceFile:       u.SourceFile,
		Hash:             firstValue(hexDigest(string(u.Upload.SHA256)), hexDigest(string(u.Upload.MD5))),
		MetaData:         metadata("Size", string(u.FileSize)),
	}, string(u.Modified), string(u.LastAccessed), string(u.Changed), string(u.Created))
}
