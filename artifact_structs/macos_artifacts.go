package artifact_structs

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

// macOS timeline parsers: built-in artifacts plus Artifact Exchange ones (registered by base name), and the
// cross-platform Generic.Collectors.File. Every Cocoa/WebKit time is already converted to RFC 3339 by the artifact VQL.
func init() {
	for key, mapper := range map[string]rowMapper{
		"MacOS.System.QuarantineEvents":                        decodeAs(mapMacQuarantineEvent),
		"MacOS.Detection.InstallHistory/Install History":       decodeAs(mapMacInstallHistory),
		"MacOS.Applications.Chrome.History":                    decodeAs(mapMacChromeHistory),
		"MacOS.System.TCC":                                     decodeAs(mapMacTCC),
		"MacOS.System.Users":                                   decodeAs(mapMacUsers),
		"MacOS.Detection.Autoruns/LaunchAgentsDaemons":         decodeAs(mapMacLaunchd),
		"MacOS.Detection.Autoruns/crontabs":                    decodeAs(mapMacCrontab),
		"MacOS.Detection.Autoruns/Sandboxed Loginitems":        decodeAs(mapMacAutorunFile),
		"MacOS.Detection.Autoruns/ScriptingAdditions":          decodeAs(mapMacAutorunFile),
		"MacOS.Detection.Autoruns/StartupItems":                decodeAs(mapMacAutorunFile),
		"MacOS.Detection.Autoruns/MiscItems":                   decodeAs(mapMacAutorunFile),
		"MacOS.Detection.Autoruns/LoginItems":                  decodeAs(mapMacAutorunFile),
		"MacOS.Network.Netstat":                                decodeAs(mapNetstatEnriched),
		"MacOS.Search.FileFinder":                              decodeAs(mapFileFinder),
		"MacOS.System.Packages":                                decodeAs(mapMacPackage),
		"MacOS.Forensics.FSEvents":                             decodeAs(mapMacFSEvent),
		"MacOS.System.Wifi":                                    decodeAs(mapMacWifi),
		"MacOS.Network.RecentWifiNetworks":                     decodeAs(mapMacWifi), // Exchange: same time columns
		"MacOS.UnifiedLogHunter":                               decodeAs(mapMacUnifiedLogHunter),
		"MacOS.UnifiedLogParser":                               decodeAs(mapMacUnifiedLogParser),
		"MacOS.Applications.Safari.History/History":            decodeAs(mapMacSafariHistory),
		"MacOS.Applications.Safari.Downloads/Downloads":        decodeAs(mapMacSafariDownload),
		"MacOS.Applications.Firefox.History":                   decodeAs(mapMacFirefoxHistory),
		"MacOS.Applications.KnowledgeC/Application Activities": decodeAs(mapMacKnowledgeC),
		"MacOS.Applications.NetworkUsage":                      decodeAs(mapMacNetworkUsage),
		"MacOS.Applications.Notes":                             decodeAs(mapMacNotes),
		"MacOS.Network.DHCP/":                                  decodeAs(mapMacDHCP),
		"MacOS.Network.LittleSnitch":                           decodeAs(mapMacLittleSnitch),
		"MacOS.Network.Bluetooth":                              decodeAs(mapMacBluetooth),
		"MacOS.Sys.BashHistory/Sessions":                       decodeAs(mapMacBashSession),
		"MacOS.Forensics.ASL":                                  decodeAs(mapMacASL),
		"MacOS.Applications.SavedState":                        decodeAs(mapMacSavedState),
		"MacOS.Sys.Automator/Actions":                          decodeAs(mapMacAutomator),
		"MacOS.Sys.Automator/Workflows":                        decodeAs(mapMacAutomator),
		"MacOS.Logs.MacMonitor":                                decodeAs(mapMacMonitor),
		"Generic.Collectors.File/All Matches Metadata":         decodeAs(mapCollectedFile),
		"Generic.Collectors.File/Uploads":                      decodeAs(mapCollectedFile),
	} {
		unixTimelineMappers[key] = mapper
	}
}

// MacOS.System.QuarantineEvents - LSQuarantine download records
type macQuarantineEvent struct {
	DownloadTime FlexString `json:"DownloadTime"`
	DownloadURL  string     `json:"DownloadURL"`
	Origin       string     `json:"Origin"`
	AgentName    string     `json:"AgentName"`
	AgentBundle  string     `json:"AgentBundle"`
	User         string     `json:"User"`
	EventUUID    string     `json:"EventUUID"`
}

func mapMacQuarantineEvent(q macQuarantineEvent) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(q.DownloadTime)),
		TimestampDesc:    "Downloaded",
		EventType:        "File Downloaded",
		EventDescription: "Downloaded " + q.DownloadURL,
		SourceUser:       q.User,
		DestinationHost:  urlHost(q.DownloadURL),
		ProcessPath:      firstValue(q.AgentName, q.AgentBundle),
		MetaData:         metadata("Origin", q.Origin, "AgentBundle", q.AgentBundle, "EventUUID", q.EventUUID),
	}}
}

// MacOS.Detection.InstallHistory - /Library/Receipts/InstallHistory.plist
type macInstallHistory struct {
	DisplayName        string     `json:"DisplayName"`
	DisplayVersion     string     `json:"DisplayVersion"`
	ProcessName        string     `json:"ProcessName"`
	InstallDate        FlexString `json:"InstallDate"`
	ContentType        string     `json:"ContentType"`
	PackageIdentifiers FlexString `json:"PackageIdentifiers"`
}

func mapMacInstallHistory(i macInstallHistory) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(i.InstallDate)),
		TimestampDesc:    "Installed",
		EventType:        "Software Installed",
		EventDescription: strings.TrimSpace("Installed " + i.DisplayName + " " + i.DisplayVersion),
		ProcessPath:      i.ProcessName,
		MetaData:         metadata("ContentType", i.ContentType, "Packages", string(i.PackageIdentifiers)),
	}}
}

// MacOS.Applications.Chrome.History - one row per URL at its last visit
type macChromeHistory struct {
	User          string     `json:"User"`
	OSPath        string     `json:"OSPath"`
	VisitedURL    string     `json:"visited_url"`
	Title         string     `json:"title"`
	VisitCount    FlexString `json:"visit_count"`
	TypedCount    FlexString `json:"typed_count"`
	LastVisitTime FlexString `json:"last_visit_time"`
}

func mapMacChromeHistory(c macChromeHistory) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(c.LastVisitTime)),
		TimestampDesc:    "Last Visited",
		EventType:        "Browser History",
		EventDescription: strings.TrimSpace(c.VisitedURL + " " + c.Title),
		SourceUser:       c.User,
		DestinationHost:  urlHost(c.VisitedURL),
		EvidencePath:     c.OSPath,
		MetaData:         metadata("Title", c.Title, "VisitCount", string(c.VisitCount), "TypedCount", string(c.TypedCount)),
	}}
}

// MacOS.System.TCC - privacy permission grants (Full Disk Access, camera, ...)
type macTCC struct {
	LastModified             FlexString `json:"LastModified"`
	Service                  string     `json:"Service"`
	Client                   string     `json:"Client"`
	ClientType               string     `json:"ClientType"`
	Allowed                  FlexString `json:"Allowed"`
	User                     string     `json:"User"`
	IndirectObjectIdentifier string     `json:"IndirectObjectIdentifier"`
	OSPath                   string     `json:"_OSPath"`
}

func mapMacTCC(t macTCC) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(t.LastModified)),
		TimestampDesc:    "Last Modified",
		EventType:        "TCC Permission",
		EventDescription: fmt.Sprintf("TCC %v for %v (Allowed: %v)", t.Service, t.Client, t.Allowed),
		SourceUser:       t.User,
		ProcessPath:      t.Client,
		EvidencePath:     t.OSPath,
		MetaData:         metadata("ClientType", t.ClientType, "IndirectObject", t.IndirectObjectIdentifier),
	}}
}

// MacOS.System.Users - account creation, last failed login and password change, one row each
type macUser struct {
	Name                 string     `json:"Name"`
	RealName             string     `json:"RealName"`
	Uid                  FlexString `json:"Uid"`
	HomeDir              string     `json:"HomeDir"`
	UserShell            string     `json:"UserShell"`
	AppleId              string     `json:"AppleId"`
	CreationTime         FlexString `json:"CreationTime"`
	FailedLoginCount     FlexString `json:"FailedLoginCount"`
	FailedLoginTimestamp FlexString `json:"FailedLoginTimestamp"`
	PasswordLastSetTime  FlexString `json:"PasswordLastSetTime"`
}

func mapMacUsers(u macUser) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		SourceUser: u.Name,
		MetaData: metadata("RealName", u.RealName, "Uid", string(u.Uid), "HomeDir", u.HomeDir, "Shell", u.UserShell,
			"AppleId", u.AppleId, "FailedLoginCount", string(u.FailedLoginCount)),
	}
	records := make([]vars.ShallowRecord, 0, 3)
	for _, event := range []struct{ when, desc, eventType string }{
		{string(u.CreationTime), "Created", "User Account Created"},
		{string(u.FailedLoginTimestamp), "Last Failed Login", "User Failed Login"},
		{string(u.PasswordLastSetTime), "Password Last Set", "User Password Set"},
	} {
		if t := parseTime(event.when); vars.FormatTimestamp(t) != "" {
			record := base
			record.Timestamp, record.TimestampDesc, record.EventType = t, event.desc, event.eventType
			record.EventDescription = event.eventType + ": " + u.Name
			records = append(records, record)
		}
	}
	return records
}

// MacOS.Detection.Autoruns/LaunchAgentsDaemons - launchd plists, timed by the plist's mtime
type macLaunchd struct {
	OSPath        string     `json:"OSPath"`
	Mtime         FlexString `json:"Mtime"`
	Program       string     `json:"Program"`
	Hash          *hashSet   `json:"Hash"`
	LaunchdConfig struct {
		Label            string     `json:"Label"`
		ProgramArguments []string   `json:"ProgramArguments"`
		RunAtLoad        FlexString `json:"RunAtLoad"`
		KeepAlive        FlexString `json:"KeepAlive"`
		UserName         string     `json:"UserName"`
	} `json:"LaunchdConfig"`
}

func mapMacLaunchd(l macLaunchd) []vars.ShallowRecord {
	record := vars.ShallowRecord{
		Timestamp:        parseTime(string(l.Mtime)),
		TimestampDesc:    "Modified",
		EventType:        "Launchd Persistence",
		EventDescription: strings.TrimSpace("LaunchAgent/Daemon " + l.LaunchdConfig.Label),
		SourceUser:       l.LaunchdConfig.UserName,
		ProcessPath:      l.Program,
		CommandLine:      strings.Join(l.LaunchdConfig.ProgramArguments, " "),
		SourceFile:       l.OSPath,
		MetaData:         metadata("RunAtLoad", string(l.LaunchdConfig.RunAtLoad), "KeepAlive", string(l.LaunchdConfig.KeepAlive)),
	}
	if l.Hash != nil {
		record.Hash = l.Hash.best()
	}
	return []vars.ShallowRecord{record}
}

// MacOS.Detection.Autoruns/crontabs - User is the crontab file name, i.e. the owning user
type macCrontab struct {
	Event   string     `json:"Event"`
	Mtime   FlexString `json:"Mtime"`
	User    string     `json:"User"`
	Command string     `json:"Command"`
	Path    string     `json:"Path"`
	Minute  FlexString `json:"Minute"`
	Hour    FlexString `json:"Hour"`
}

func mapMacCrontab(c macCrontab) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(c.Mtime)),
		TimestampDesc:    "Modified",
		EventType:        "Cron Persistence",
		EventDescription: "Crontab entry: " + c.Command,
		SourceUser:       c.User,
		CommandLine:      c.Command,
		SourceFile:       c.Path,
		MetaData:         metadata("Event", c.Event, "Minute", string(c.Minute), "Hour", string(c.Hour)),
	}}
}

// The remaining MacOS.Detection.Autoruns sources are plain file listings: OSPath, Mtime (and Upload)
type macAutorunFile struct {
	OSPath string     `json:"OSPath"`
	Mtime  FlexString `json:"Mtime"`
}

func mapMacAutorunFile(a macAutorunFile) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Mtime)),
		TimestampDesc:    "Modified",
		EventType:        "Autorun File",
		EventDescription: "Autorun file " + a.OSPath,
		SourceFile:       a.OSPath,
	}}
}

// MacOS.System.Packages - installed app bundles from system_profiler, timed at bundle modification
type macPackage struct {
	Name         string     `json:"Name"`
	Version      string     `json:"Version"`
	Path         string     `json:"Path"`
	LastModified FlexString `json:"LastModified"`
	ObtainedFrom string     `json:"ObtainedFrom"`
	SignedBy     FlexString `json:"SignedBy"`
}

func mapMacPackage(p macPackage) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(p.LastModified)),
		TimestampDesc:    "Modified",
		EventType:        "Application Bundle",
		EventDescription: strings.TrimSpace(p.Name + " " + p.Version),
		ProcessPath:      p.Path,
		MetaData:         metadata("ObtainedFrom", p.ObtainedFrom, "SignedBy", string(p.SignedBy)),
	}}
}

// MacOS.Forensics.FSEvents - records carry no time; the .fseventsd file's mtime bounds when they happened
type macFSEvent struct {
	EntryPath   string     `json:"EntryPath"`
	EntryID     FlexString `json:"EntryId"`
	EntryFlags  string     `json:"EntryFlags"`
	FileID      FlexString `json:"FileId"`
	SourceFile  string     `json:"SourceFile"`
	SourceMtime FlexString `json:"SourceMtime"`
}

func mapMacFSEvent(f macFSEvent) []vars.ShallowRecord {
	if f.EntryPath == "" { // end-of-transaction markers
		return nil
	}
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(f.SourceMtime)),
		TimestampDesc:    "FSEvents Log Modified (event at or before)",
		EventType:        "FSEvent",
		EventDescription: f.EntryFlags,
		SourceFile:       "/" + strings.TrimPrefix(f.EntryPath, "/"),
		EvidencePath:     f.SourceFile,
		MetaData:         metadata("EntryId", string(f.EntryID), "FileId", string(f.FileID)),
	}}
}

// MacOS.System.Wifi and MacOS.Network.RecentWifiNetworks (Exchange) - known networks, one row per join/add time
type macWifi struct {
	SSID             FlexString `json:"SSID"`
	Network          FlexString `json:"Network"`
	SecurityType     FlexString `json:"SecurityType"`
	AddedAt          FlexString `json:"AddedAt"`
	UpdatedAt        FlexString `json:"UpdatedAt"`
	LastAutoJoinAt   FlexString `json:"LastAutoJoinAt"`
	LastManualJoinAt FlexString `json:"LastManualJoinAt"`
	JoinedByUserAt   FlexString `json:"JoinedByUserAt"`
	JoinedBySystemAt FlexString `json:"JoinedBySystemAt"`
}

func mapMacWifi(w macWifi) []vars.ShallowRecord {
	ssid := firstValue(string(w.SSID), string(w.Network))
	records := make([]vars.ShallowRecord, 0, 4)
	for _, event := range []struct{ when, desc string }{
		{string(w.AddedAt), "Added"}, {string(w.UpdatedAt), "Updated"}, {string(w.LastAutoJoinAt), "Last Auto Join"},
		{string(w.LastManualJoinAt), "Last Manual Join"}, {string(w.JoinedByUserAt), "Joined By User"},
		{string(w.JoinedBySystemAt), "Joined By System"},
	} {
		if t := parseTime(event.when); vars.FormatTimestamp(t) != "" {
			records = append(records, vars.ShallowRecord{
				Timestamp:        t,
				TimestampDesc:    event.desc,
				EventType:        "WiFi Network",
				EventDescription: "WiFi " + ssid + ": " + event.desc,
				DestinationHost:  ssid,
				MetaData:         metadata("SecurityType", string(w.SecurityType)),
			})
		}
	}
	return records
}

// MacOS.UnifiedLogHunter (Exchange) - `log show --style json` rows
type macUnifiedLogHunter struct {
	EventTime        FlexString `json:"EventTime"`
	EventMessage     FlexString `json:"EventMessage"`
	EventType        string     `json:"EventType"`
	MessageType      string     `json:"MessageType"`
	Category         string     `json:"Category"`
	Subsystem        string     `json:"Subsystem"`
	PID              FlexString `json:"PID"`
	ProcessImagePath string     `json:"ProcessImagePath"`
	SenderImagePath  string     `json:"SenderImagePath"`
	ActivityID       FlexString `json:"ActivityID"`
}

func mapMacUnifiedLogHunter(u macUnifiedLogHunter) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(u.EventTime)),
		TimestampDesc:    "Event Logged",
		EventType:        "Unified Log",
		EventDescription: unifiedLogDescription(u.Subsystem, u.Category, string(u.EventMessage)),
		ProcessPath:      u.ProcessImagePath,
		PID:              string(u.PID),
		MetaData: metadata("EventType", u.EventType, "MessageType", u.MessageType, "Sender", u.SenderImagePath,
			"ActivityID", string(u.ActivityID)),
	}}
}

// MacOS.UnifiedLogParser (Exchange) - Mandiant unifiedlog_parser CSV; its column names contain spaces
type macUnifiedLogParser struct {
	Timestamp FlexString `json:"Timestamp"`
	EventType string     `json:"Event Type"`
	LogType   string     `json:"Log Type"`
	Subsystem string     `json:"Subsystem"`
	PID       FlexString `json:"PID"`
	EUID      FlexString `json:"EUID"`
	Library   string     `json:"Library"`
	Category  string     `json:"Category"`
	Process   string     `json:"Process"`
	Message   FlexString `json:"Message"`
	BootUUID  string     `json:"Boot UUID"`
}

func mapMacUnifiedLogParser(u macUnifiedLogParser) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(u.Timestamp)),
		TimestampDesc:    "Event Logged",
		EventType:        "Unified Log",
		EventDescription: unifiedLogDescription(u.Subsystem, u.Category, string(u.Message)),
		ProcessPath:      u.Process,
		PID:              string(u.PID),
		SourceUser:       string(u.EUID),
		MetaData:         metadata("EventType", u.EventType, "LogType", u.LogType, "Library", u.Library, "BootUUID", u.BootUUID),
	}}
}

func unifiedLogDescription(subsystem string, category string, message string) string {
	prefix := strings.Trim(subsystem+"/"+category, "/")
	if prefix == "" {
		return singleLine(message)
	}
	return prefix + ": " + singleLine(message)
}

// MacOS.Applications.Safari.History/History (Exchange)
type macSafariHistory struct {
	VisitTime  FlexString `json:"VisitTime"`
	User       string     `json:"User"`
	PageTitle  string     `json:"PageTitle"`
	URL        string     `json:"URL"`
	VisitCount FlexString `json:"VisitCount"`
	FilePath   string     `json:"FilePath"`
}

func mapMacSafariHistory(s macSafariHistory) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(s.VisitTime)),
		TimestampDesc:    "Visited",
		EventType:        "Browser History",
		EventDescription: strings.TrimSpace(s.URL + " " + s.PageTitle),
		SourceUser:       s.User,
		DestinationHost:  urlHost(s.URL),
		EvidencePath:     s.FilePath,
		MetaData:         metadata("Title", s.PageTitle, "VisitCount", string(s.VisitCount)),
	}}
}

// MacOS.Applications.Safari.Downloads/Downloads (Exchange) - one row at start and, if recorded, one at end
type macSafariDownload struct {
	StartTime       FlexString `json:"StartTime"`
	EndTime         FlexString `json:"EndTime"`
	User            string     `json:"User"`
	DownloadPath    string     `json:"DownloadPath"`
	URL             string     `json:"URL"`
	BytesDownloaded FlexString `json:"BytesDownloaded"`
	BytesTotal      FlexString `json:"BytesTotal"`
	FilePath        string     `json:"FilePath"`
}

func mapMacSafariDownload(d macSafariDownload) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "File Downloaded",
		EventDescription: "Download " + d.URL + " to " + d.DownloadPath,
		SourceUser:       d.User,
		DestinationHost:  urlHost(d.URL),
		SourceFile:       d.DownloadPath,
		EvidencePath:     d.FilePath,
		MetaData:         metadata("URL", d.URL, "BytesDownloaded", string(d.BytesDownloaded), "BytesTotal", string(d.BytesTotal)),
	}
	records := make([]vars.ShallowRecord, 0, 2)
	for _, event := range []struct{ when, desc string }{{string(d.StartTime), "Download Started"}, {string(d.EndTime), "Download Finished"}} {
		if t := parseTime(event.when); vars.FormatTimestamp(t) != "" {
			record := base
			record.Timestamp, record.TimestampDesc = t, event.desc
			records = append(records, record)
		}
	}
	return records
}

// MacOS.Applications.Firefox.History (Exchange) - visit_time is a zone-less UTC SQLite datetime
type macFirefoxHistory struct {
	User       string     `json:"User"`
	OSPath     string     `json:"OSPath"`
	VisitTime  FlexString `json:"visit_time"`
	VisitedURL string     `json:"visited_url"`
	Title      string     `json:"title"`
	VisitCount FlexString `json:"visit_count"`
	Typed      FlexString `json:"typed"`
}

func mapMacFirefoxHistory(f macFirefoxHistory) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(f.VisitTime)),
		TimestampDesc:    "Visited",
		EventType:        "Browser History",
		EventDescription: strings.TrimSpace(f.VisitedURL + " " + f.Title),
		SourceUser:       f.User,
		DestinationHost:  urlHost(f.VisitedURL),
		EvidencePath:     f.OSPath,
		MetaData:         metadata("Title", f.Title, "VisitCount", string(f.VisitCount), "Typed", string(f.Typed)),
	}}
}

// MacOS.Applications.KnowledgeC/Application Activities (Exchange) - app usage. Start/End are SQLite 'LOCALTIME'
// strings and the artifact's own Timestamp treats local time as UTC, so Start is shifted back by OffsetGMT hours.
type macKnowledgeC struct {
	OffsetGMT   FlexString `json:"OffsetGMT"`
	Start       string     `json:"Start"`
	End         string     `json:"End"`
	Usage       FlexString `json:"Usage"`
	StreamName  string     `json:"StreamName"`
	StreamValue string     `json:"StreamValue"`
	Title       string     `json:"Title"`
	Activity    string     `json:"Activity"`
}

func mapMacKnowledgeC(k macKnowledgeC) []vars.ShallowRecord {
	start := parseTime(k.Start)
	var offset int // whole hours: the artifact computes ZSECONDSFROMGMT/3600 in integer SQL arithmetic
	if _, err := fmt.Sscan(string(k.OffsetGMT), &offset); err == nil && !start.IsZero() {
		start = start.Add(-time.Duration(offset) * time.Hour)
	}
	return []vars.ShallowRecord{{
		Timestamp:        start,
		TimestampDesc:    "Usage Started",
		EventType:        "Application Usage (" + k.StreamName + ")",
		EventDescription: strings.TrimSpace(k.StreamValue + " " + k.Title),
		ProcessPath:      k.StreamValue,
		MetaData: metadata("UsageSeconds", string(k.Usage), "LocalStart", k.Start, "LocalEnd", k.End,
			"OffsetGMT", string(k.OffsetGMT), "Activity", k.Activity),
	}}
}

// MacOS.Applications.NetworkUsage (Exchange) - per-process network byte counts; Timestamp is the last-seen time
type macNetworkUsage struct {
	Timestamp      FlexString `json:"Timestamp"`
	FirstTimestamp FlexString `json:"FirstTimestamp"`
	BundleID       string     `json:"BundleID"`
	ProcessName    string     `json:"ProcessName"`
	WifiIn         FlexString `json:"WifiIn"`
	WifiOut        FlexString `json:"WifiOut"`
	WiredIn        FlexString `json:"WiredIn"`
	WiredOut       FlexString `json:"WiredOut"`
}

func mapMacNetworkUsage(n macNetworkUsage) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(n.Timestamp)),
		TimestampDesc:    "Last Seen",
		EventType:        "Process Network Usage",
		EventDescription: strings.TrimSpace(fmt.Sprintf("%v %v network usage", n.ProcessName, n.BundleID)),
		ProcessPath:      n.ProcessName,
		MetaData: metadata("BundleID", n.BundleID, "FirstSeen", helpersNormalize(string(n.FirstTimestamp)),
			"WifiIn", string(n.WifiIn), "WifiOut", string(n.WifiOut), "WiredIn", string(n.WiredIn), "WiredOut", string(n.WiredOut)),
	}}
}

// MacOS.Applications.Notes (Exchange) - one row at creation and one at last open
type macNote struct {
	User           string     `json:"User"`
	Title          string     `json:"Title"`
	Snippet        string     `json:"Snippet"`
	CreatedTime    FlexString `json:"CreatedTime"`
	LastOpenedTime FlexString `json:"LastOpenedTime"`
	Directory      string     `json:"Directory"`
	AttachmentName FlexString `json:"AttachmentName"`
	OSPath         string     `json:"OSPath"`
}

func mapMacNotes(n macNote) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "Apple Note",
		EventDescription: "Note: " + n.Title,
		SourceUser:       n.User,
		EvidencePath:     n.OSPath,
		MetaData:         metadata("Snippet", n.Snippet, "Directory", n.Directory, "Attachment", string(n.AttachmentName)),
	}
	records := make([]vars.ShallowRecord, 0, 2)
	for _, event := range []struct{ when, desc string }{{string(n.CreatedTime), "Created"}, {string(n.LastOpenedTime), "Last Opened"}} {
		if t := parseTime(event.when); vars.FormatTimestamp(t) != "" {
			record := base
			record.Timestamp, record.TimestampDesc = t, event.desc
			records = append(records, record)
		}
	}
	return records
}

// MacOS.Network.DHCP (Exchange) - DHCP leases: the address this Mac held and the router that gave it out
type macDHCP struct {
	OSPath          string     `json:"OSPath"`
	Interface       string     `json:"Interface"`
	RouterIPAddress string     `json:"RouterIPAddress"`
	SSID            string     `json:"SSID"`
	IPAddress       string     `json:"IPAddress"`
	LeaseLength     FlexString `json:"LeaseLength"`
	LeaseStartDate  FlexString `json:"LeaseStartDate"`
}

func mapMacDHCP(d macDHCP) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(d.LeaseStartDate)),
		TimestampDesc:    "Lease Started",
		EventType:        "DHCP Lease",
		EventDescription: strings.TrimSpace(fmt.Sprintf("DHCP lease %v on %v %v", d.IPAddress, d.Interface, d.SSID)),
		SourceIP:         d.IPAddress,
		DestinationHost:  d.RouterIPAddress,
		EvidencePath:     d.OSPath,
		MetaData:         metadata("SSID", d.SSID, "Interface", d.Interface, "LeaseLength", string(d.LeaseLength)),
	}}
}

// MacOS.Network.LittleSnitch (Exchange) - exported Little Snitch connection log; several columns contain spaces
type macLittleSnitch struct {
	Time           FlexString `json:"Time"`
	Direction      string     `json:"Direction"`
	UID            FlexString `json:"UID"`
	IPAddress      string     `json:"IP Address"`
	RemoteHostname string     `json:"Remote Hostname"`
	Port           FlexString `json:"Port"`
	ConnectCount   FlexString `json:"Connect Count"`
	DenyCount      FlexString `json:"Deny Count"`
	BytesIn        FlexString `json:"Bytes In"`
	BytesOut       FlexString `json:"Bytes Out"`
	Executable     string     `json:"Executable"`
	Parent         string     `json:"Parent"`
}

func mapMacLittleSnitch(l macLittleSnitch) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(l.Time)),
		TimestampDesc:    "Connection Logged",
		EventType:        "Network Connection",
		EventDescription: strings.TrimSpace(fmt.Sprintf("%v %v %v:%v", l.Direction, l.Executable, firstValue(l.RemoteHostname, l.IPAddress), l.Port)),
		DestinationHost:  firstValue(l.RemoteHostname, l.IPAddress),
		ProcessPath:      l.Executable,
		SourceUser:       string(l.UID),
		MetaData: metadata("IP", l.IPAddress, "Port", string(l.Port), "Parent", l.Parent, "Connects", string(l.ConnectCount),
			"Denies", string(l.DenyCount), "BytesIn", string(l.BytesIn), "BytesOut", string(l.BytesOut)),
	}}
}

// MacOS.Network.Bluetooth (Exchange) - paired/seen Bluetooth devices
type macBluetooth struct {
	Name       string     `json:"Name"`
	LastSeen   FlexString `json:"LastSeen"`
	MACAddress string     `json:"MACAddress"`
	VendorID   FlexString `json:"DeviceIdVendor"`
	ProductID  FlexString `json:"DeviceIDProduct"`
}

func mapMacBluetooth(b macBluetooth) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(b.LastSeen)),
		TimestampDesc:    "Last Seen",
		EventType:        "Bluetooth Device",
		EventDescription: strings.TrimSpace("Bluetooth device " + b.Name + " " + b.MACAddress),
		DestinationHost:  firstValue(b.Name, b.MACAddress),
		MetaData:         metadata("MAC", b.MACAddress, "Vendor", string(b.VendorID), "Product", string(b.ProductID)),
	}}
}

// MacOS.Sys.BashHistory/Sessions (Exchange) - commands from per-terminal session histories. A command ran sometime
// in its session, so it is placed at the session start; SessionStarted is a subquery result, often [{"Btime": ...}].
type macBashSession struct {
	Line           string     `json:"Line"`
	SessionStarted FlexString `json:"SessionStarted"`
	SessionEnded   FlexString `json:"SessionEnded"`
	SessionResumed FlexString `json:"SessionResumed"`
	FullPath       string     `json:"FullPath"`
}

func mapMacBashSession(b macBashSession) []vars.ShallowRecord {
	timestamp, desc := firstTimeIn(string(b.SessionStarted)), "Session Started (command ran during session)"
	if vars.FormatTimestamp(timestamp) == "" {
		timestamp, desc = firstTimeIn(string(b.SessionEnded)), "Session Ended (command ran during session)"
	}
	return []vars.ShallowRecord{{
		Timestamp:        timestamp,
		TimestampDesc:    desc,
		EventType:        "Shell History",
		EventDescription: b.Line,
		CommandLine:      b.Line,
		EvidencePath:     b.FullPath,
		MetaData:         metadata("SessionEnded", helpersNormalize(string(b.SessionEnded)), "SessionResumed", helpersNormalize(string(b.SessionResumed))),
	}}
}

// MacOS.Forensics.ASL (Exchange) - legacy Apple System Log records
type macASL struct {
	Time       FlexString `json:"Time"`
	Level      FlexString `json:"Level"`
	PID        FlexString `json:"PID"`
	UID        FlexString `json:"UID"`
	Host       string     `json:"Host"`
	Sender     string     `json:"Sender"`
	Facility   string     `json:"Facility"`
	Message    FlexString `json:"Message"`
	SourcePath string     `json:"SourcePath"`
}

func mapMacASL(a macASL) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Time)),
		TimestampDesc:    "Event Logged",
		EventType:        "ASL Entry",
		EventDescription: strings.TrimPrefix(a.Sender+": "+singleLine(string(a.Message)), ": "),
		SourceHost:       a.Host,
		SourceUser:       string(a.UID),
		ProcessPath:      a.Sender,
		PID:              string(a.PID),
		EvidencePath:     a.SourcePath,
		MetaData:         metadata("Level", string(a.Level), "Facility", a.Facility),
	}}
}

// MacOS.Applications.SavedState (Exchange) - per-app window state; ModTime is often null, so Btime backs it up
type macSavedState struct {
	ModTime     FlexString `json:"ModTime"`
	Btime       FlexString `json:"Btime"`
	OSPath      string     `json:"OSPath"`
	Name        string     `json:"Name"`
	User        string     `json:"_User"`
	WindowTitle FlexString `json:"WindowTitle"`
}

func mapMacSavedState(s macSavedState) []vars.ShallowRecord {
	timestamp, desc := parseTime(string(s.ModTime)), "Modified"
	if vars.FormatTimestamp(timestamp) == "" {
		timestamp, desc = parseTime(string(s.Btime)), "Born"
	}
	return []vars.ShallowRecord{{
		Timestamp:        timestamp,
		TimestampDesc:    desc,
		EventType:        "Application Saved State",
		EventDescription: strings.TrimSpace(s.Name + " " + string(s.WindowTitle)),
		SourceUser:       s.User,
		ProcessPath:      s.Name,
		EvidencePath:     s.OSPath,
		MetaData:         metadata("WindowTitle", string(s.WindowTitle)),
	}}
}

// MacOS.Sys.Automator/Actions and /Workflows (Exchange) - Timestamp is the bundle's mtime
type macAutomator struct {
	Timestamp      FlexString `json:"Timestamp"`
	Name           string     `json:"Name"`
	Application    FlexString `json:"Application"`
	ExecutableName string     `json:"ExecutableName"`
	Description    FlexString `json:"Description"`
}

func mapMacAutomator(a macAutomator) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Timestamp)),
		TimestampDesc:    "Modified",
		EventType:        "Automator Item",
		EventDescription: "Automator " + a.Name,
		ProcessPath:      a.ExecutableName,
		SourceFile:       a.Name,
		MetaData:         metadata("Application", string(a.Application), "Description", truncate(string(a.Description), 300)),
	}}
}

// MacOS.Logs.MacMonitor (Exchange) - Red Canary Mac Monitor endpoint-security events
type macMonitor struct {
	Timestamp               FlexString `json:"Timestamp"`
	EventType               string     `json:"EventType"`
	ProcessName             string     `json:"ProcessName"`
	InitiatingProcessPath   string     `json:"InitiatingProcessPath"`
	InitiatingProcessName   string     `json:"InitiatingProcessName"`
	InitiatingPID           FlexString `json:"InitiatingPID"`
	InitiatingUser          string     `json:"InitiatingUser"`
	InitiatingSigningID     string     `json:"InitiatingProcessSigningID"`
	InitiatingProcessCDHash string     `json:"InitiatingProcessCDHash"`
}

func mapMacMonitor(m macMonitor) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(m.Timestamp)),
		TimestampDesc:    "Event Logged",
		EventType:        "Mac Monitor " + m.EventType,
		EventDescription: strings.TrimSpace(m.EventType + " " + m.ProcessName),
		SourceUser:       m.InitiatingUser,
		ProcessPath:      m.InitiatingProcessPath,
		PID:              string(m.InitiatingPID),
		Hash:             hexDigest(m.InitiatingProcessCDHash),
		MetaData:         metadata("SigningID", m.InitiatingSigningID, "CDHash", m.InitiatingProcessCDHash),
	}}
}

// Generic.Collectors.File - file collection metadata (any OS); one row per distinct MACB time
type collectedFile struct {
	SourceFile       string     `json:"SourceFile"`
	Size             FlexString `json:"Size"`
	FileSize         FlexString `json:"FileSize"`
	Created          FlexString `json:"Created"`
	Changed          FlexString `json:"Changed"`
	LastAccessed     FlexString `json:"LastAccessed"`
	Modified         FlexString `json:"Modified"`
	SourceFileSha256 string     `json:"SourceFileSha256"`
}

func mapCollectedFile(c collectedFile) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "Collected File",
		EventDescription: c.SourceFile,
		SourceFile:       c.SourceFile,
		Hash:             hexDigest(c.SourceFileSha256),
		MetaData:         metadata("Size", firstValue(string(c.Size), string(c.FileSize))),
	}
	return fileTimes(base, string(c.Modified), string(c.LastAccessed), string(c.Changed), string(c.Created))
}

// rfc3339Pattern finds the first RFC 3339 time inside a larger value, such as a subquery result [{"Btime": "..."}]
var rfc3339Pattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})`)

func firstTimeIn(s string) time.Time {
	if t := parseTime(s); !t.IsZero() {
		return t
	}
	return parseTime(rfc3339Pattern.FindString(s))
}

// helpersNormalize renders a time value for metadata in the timeline's timestamp layout, or keeps it as-is
func helpersNormalize(s string) string {
	if t := firstTimeIn(s); vars.FormatTimestamp(t) != "" {
		return vars.FormatTimestamp(t)
	}
	return s
}
