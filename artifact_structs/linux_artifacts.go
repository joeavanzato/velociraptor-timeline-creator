package artifact_structs

import (
	"fmt"
	"strings"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

// Linux timeline parsers: built-in artifacts plus Artifact Exchange ones (registered by base name). Column names come
// from the artifact YAML and, where Velociraptor ships one, its golden test output. See unix_timeline.go for dispatch.
func init() {
	for key, mapper := range map[string]rowMapper{
		"Linux.Forensics.Journal/":                       decodeAs(mapLinuxJournal),
		"Linux.Sys.LastUserLogin":                        decodeAs(mapLinuxLastUserLogin),
		"Linux.Syslog.SSHLogin":                          decodeAs(mapSSHLogin),
		"Linux.Carving.SSHLogs":                          decodeAs(mapSSHLogin), // Exchange: same columns plus logsource and Offset
		"Linux.Sys.Pslist":                               decodeAs(mapLinuxPslist),
		"Linux.Search.FileFinder":                        decodeAs(mapFileFinder),
		"Linux.Forensics.ImmutableFiles":                 decodeAs(mapFileFinder),
		"Linux.Sys.SUID":                                 decodeAs(mapLinuxSUID),
		"Linux.Sysinternals.Autoruns":                    decodeAs(mapLinuxAutoruns),
		"Linux.Network.NetstatEnriched":                  decodeAs(mapNetstatEnriched),
		"Linux.Sys.Crontab/CronScripts":                  decodeAs(mapLinuxCronScript),
		"Linux.Debian.Packages/Snaps":                    decodeAs(mapLinuxSnap),
		"Linux.Sys.JournalCtl":                           decodeAs(mapLinuxJournalCtl),
		"Linux.Sys.APTHistory":                           decodeAs(mapLinuxAPTHistory),
		"Linux.Forensics.RecentlyUsed/Recent Entries":    decodeAs(mapLinuxRecentlyUsed),
		"Linux.Network.NM.Connections/Connections":       decodeAs(mapNMConnection),
		"Linux.Network.NM.Connections/ActiveConnections": decodeAs(mapNMConnection),
		"Linux.Applications.Docker.Ps":                   decodeAs(mapDockerPs),
		"Linux.Applications.WgetHSTS":                    decodeAs(mapWgetHSTS),
		"Linux.Detection.MemFD/findMemFD":                decodeAs(mapMemFD),
		"Generic.CommonLogFormat.AccessLogs":             decodeAs(mapAccessLog),
		"Generic.Apache.AccessLogs":                      decodeAs(mapAccessLog), // alias of the above
		"Generic.Detection.WebShells/YaraHits":           decodeAs(mapYaraGlob),
		"Generic.Detection.WebShells/FileSystemChanges":  decodeAs(mapWebShellFileChange),
		"Generic.Detection.Yara.Glob":                    decodeAs(mapYaraGlob),
	} {
		unixTimelineMappers[key] = mapper
	}
}

// Linux.Forensics.Journal - systemd journal entries; "_"-prefixed journal fields land in System, the rest in EventData
type linuxJournal struct {
	System struct {
		Timestamp FlexString `json:"Timestamp"`
		PID       FlexString `json:"_PID"`
		UID       FlexString `json:"_UID"`
		Comm      string     `json:"_COMM"`
		Exe       string     `json:"_EXE"`
		Cmdline   string     `json:"_CMDLINE"`
		Hostname  string     `json:"_HOSTNAME"`
		Unit      string     `json:"_SYSTEMD_UNIT"`
		Transport string     `json:"_TRANSPORT"`
		BootID    string     `json:"_BOOT_ID"`
		Seq       FlexString `json:"Seq"`
	} `json:"System"`
	EventData struct {
		Message          FlexString `json:"MESSAGE"` // a byte array for binary messages
		SyslogIdentifier string     `json:"SYSLOG_IDENTIFIER"`
		Priority         FlexString `json:"PRIORITY"`
	} `json:"EventData"`
}

func mapLinuxJournal(j linuxJournal) []vars.ShallowRecord {
	identifier := firstValue(j.EventData.SyslogIdentifier, j.System.Comm)
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(j.System.Timestamp)),
		TimestampDesc:    "Event Logged",
		EventType:        "Journal Entry",
		EventDescription: strings.TrimPrefix(identifier+": "+singleLine(string(j.EventData.Message)), ": "),
		SourceHost:       j.System.Hostname,
		ProcessPath:      j.System.Exe,
		PID:              string(j.System.PID),
		CommandLine:      j.System.Cmdline,
		MetaData: metadata("UID", string(j.System.UID), "Unit", j.System.Unit, "Priority", string(j.EventData.Priority),
			"Transport", j.System.Transport, "BootID", j.System.BootID, "Seq", string(j.System.Seq)),
	}}
}

// Linux.Sys.JournalCtl (Exchange) - journalctl JSON output
type linuxJournalCtl struct {
	Timestamp        FlexString `json:"Timestamp"`
	Hostname         string     `json:"_Hostname"`
	Message          FlexString `json:"Message"`
	BootID           string     `json:"BootID"`
	SyslogIdentifier string     `json:"_SyslogIdentifier"`
	Priority         FlexString `json:"_Priority"`
	Transport        string     `json:"_Transport"`
	Cursor           string     `json:"Cursor"`
}

func mapLinuxJournalCtl(j linuxJournalCtl) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(j.Timestamp)),
		TimestampDesc:    "Event Logged",
		EventType:        "Journal Entry",
		EventDescription: strings.TrimPrefix(j.SyslogIdentifier+": "+singleLine(string(j.Message)), ": "),
		SourceHost:       j.Hostname,
		MetaData:         metadata("Priority", string(j.Priority), "Transport", j.Transport, "BootID", j.BootID, "Cursor", j.Cursor),
	}}
}

// Linux.Sys.LastUserLogin - wtmp sessions: one row at login and, when the session ended, one at logout
type linuxLastUserLogin struct {
	OSPath     string     `json:"OSPath"`
	Type       string     `json:"login_Type"`
	ID         string     `json:"login_ID"`
	PID        FlexString `json:"login_PID"`
	Host       string     `json:"login_Host"`
	User       string     `json:"login_User"`
	IPAddr     string     `json:"login_IpAddr"`
	Terminal   string     `json:"login_Terminal"`
	LoginTime  FlexString `json:"login_time"`
	LogoutTime FlexString `json:"logout_time"`
}

func mapLinuxLastUserLogin(l linuxLastUserLogin) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		SourceHost:      l.Host,
		SourceIP:        l.IPAddr,
		SourceUser:      l.User,
		DestinationUser: l.User,
		PID:             string(l.PID),
		EvidencePath:    l.OSPath,
		MetaData:        metadata("Type", l.Type, "Terminal", l.Terminal, "ID", l.ID),
	}
	if l.Type == "BOOT_TIME" {
		base.Timestamp, base.TimestampDesc, base.EventType = parseTime(string(l.LoginTime)), "System Boot", "System Boot"
		base.EventDescription = "System boot (kernel " + l.Host + ")" // wtmp stores the kernel version in the host field
		base.SourceHost, base.SourceUser, base.DestinationUser = "", "", ""
		return []vars.ShallowRecord{base}
	}
	from := ""
	if l.Host != "" {
		from = " from " + l.Host
	}
	login := base
	login.Timestamp, login.TimestampDesc, login.EventType = parseTime(string(l.LoginTime)), "Logon", "User Logon"
	login.EventDescription = fmt.Sprintf("%v logged on to %v%v", l.User, l.Terminal, from)
	records := []vars.ShallowRecord{login}
	if logout := parseTime(string(l.LogoutTime)); vars.FormatTimestamp(logout) != "" {
		record := base
		record.Timestamp, record.TimestampDesc, record.EventType = logout, "Logoff", "User Logoff"
		record.EventDescription = fmt.Sprintf("%v logged off %v%v", l.User, l.Terminal, from)
		records = append(records, record)
	}
	return records
}

// Linux.Syslog.SSHLogin / Linux.Carving.SSHLogs - sshd "Accepted"/"Failed" lines. Syslog has no year: Velociraptor guesses it.
type sshLogin struct {
	Time          FlexString `json:"Time"`
	IP            string     `json:"IP"`
	Result        string     `json:"Result"`
	Method        string     `json:"Method"`
	AttemptedUser string     `json:"AttemptedUser"`
	OSPath        string     `json:"OSPath"`
	LogSource     string     `json:"logsource"`
	Offset        FlexString `json:"Offset"`
}

func mapSSHLogin(s sshLogin) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(s.Time)),
		TimestampDesc:    "Event Logged",
		EventType:        strings.TrimSpace("SSH Login " + s.Result),
		EventDescription: strings.TrimSpace(fmt.Sprintf("SSH %v %v for %v from %v", s.Result, s.Method, s.AttemptedUser, s.IP)),
		SourceIP:         s.IP,
		SourceUser:       s.AttemptedUser,
		DestinationUser:  s.AttemptedUser,
		DestinationHost:  s.LogSource,
		EvidencePath:     s.OSPath,
		MetaData:         metadata("Method", s.Method, "Offset", string(s.Offset)),
	}}
}

// Linux.Sys.Pslist - running processes, timed at process start
type linuxPslist struct {
	Pid         FlexString `json:"Pid"`
	Ppid        FlexString `json:"Ppid"`
	Name        string     `json:"Name"`
	CommandLine string     `json:"CommandLine"`
	Exe         string     `json:"Exe"`
	Username    string     `json:"Username"`
	CreateTime  FlexString `json:"CreateTime"`
	Deleted     FlexString `json:"Deleted"`
}

func mapLinuxPslist(p linuxPslist) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(p.CreateTime)),
		TimestampDesc:    "Process Started",
		EventType:        "Process Start",
		EventDescription: fmt.Sprintf("Process started: %v (PPID %v)", p.Name, p.Ppid),
		SourceUser:       p.Username,
		ProcessPath:      p.Exe,
		PID:              string(p.Pid),
		CommandLine:      p.CommandLine,
		MetaData:         metadata("PPID", string(p.Ppid), "Deleted", string(p.Deleted)),
	}}
}

// Linux.Search.FileFinder / Linux.Forensics.ImmutableFiles / MacOS.Search.FileFinder - one row per distinct MACB time
type fileFinder struct {
	OSPath   string                     `json:"OSPath"`
	Size     FlexString                 `json:"Size"`
	Mode     FlexString                 `json:"Mode"`
	MTime    FlexString                 `json:"MTime"`
	ATime    FlexString                 `json:"ATime"`
	CTime    FlexString                 `json:"CTime"`
	BTime    FlexString                 `json:"BTime"`
	Keywords FlexString                 `json:"Keywords"`
	Hash     *hashSet                   `json:"Hash"`
	Data     struct{ Flags FlexString } `json:"Data"` // ImmutableFiles: ext4 attribute flags
}

func mapFileFinder(f fileFinder) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "File Timestamp",
		EventDescription: f.OSPath,
		SourceFile:       f.OSPath,
		MetaData:         metadata("Size", string(f.Size), "Mode", string(f.Mode), "Keywords", string(f.Keywords), "Flags", string(f.Data.Flags)),
	}
	if f.Hash != nil {
		base.Hash = f.Hash.best()
	}
	return fileTimes(base, string(f.MTime), string(f.ATime), string(f.CTime), string(f.BTime))
}

// Linux.Sys.SUID - setuid binaries; only the file's mtime is collected
type linuxSUID struct {
	Mode    string     `json:"Mode"`
	OSPath  string     `json:"OSPath"`
	Size    FlexString `json:"Size"`
	Mtime   FlexString `json:"Mtime"`
	OwnerID FlexString `json:"OwnerID"`
	GroupID FlexString `json:"GroupID"`
}

func mapLinuxSUID(s linuxSUID) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(s.Mtime)),
		TimestampDesc:    "Modified",
		EventType:        "SUID Binary",
		EventDescription: "SUID binary " + s.OSPath,
		SourceFile:       s.OSPath,
		MetaData:         metadata("Mode", s.Mode, "Size", string(s.Size), "OwnerID", string(s.OwnerID), "GroupID", string(s.GroupID)),
	}}
}

// Linux.Sysinternals.Autoruns - AutorunsForLinux CSV; Timestamp is the entry's time as the tool reports it
type linuxAutoruns struct {
	Category  string     `json:"Category"`
	Status    string     `json:"Status"`
	Name      string     `json:"Name"`
	ImagePath string     `json:"ImagePath"`
	Command   string     `json:"Command"`
	Location  string     `json:"Location"`
	Timestamp FlexString `json:"Timestamp"`
	SHA256    string     `json:"SHA256"`
	Principal string     `json:"Principal"`
	Mechanism string     `json:"Mechanism"`
	Note      string     `json:"Note"`
}

func mapLinuxAutoruns(a linuxAutoruns) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Timestamp)),
		TimestampDesc:    "Modified",
		EventType:        "Autoruns Entry",
		EventDescription: fmt.Sprintf("Autorun [%v] %v", a.Category, a.Name),
		SourceUser:       a.Principal,
		ProcessPath:      a.ImagePath,
		CommandLine:      a.Command,
		Hash:             hexDigest(a.SHA256),
		SourceFile:       a.Location,
		MetaData:         metadata("Status", a.Status, "Mechanism", a.Mechanism, "Note", a.Note),
	}}
}

// Linux.Network.NetstatEnriched / MacOS.Network.Netstat - connections, anchored at the owning process's start time
type netstatEnriched struct {
	Laddr     string     `json:"Laddr"`
	Lport     FlexString `json:"Lport"`
	Raddr     string     `json:"Raddr"`
	Rport     FlexString `json:"Rport"`
	Pid       FlexString `json:"Pid"`
	Status    string     `json:"Status"`
	Type      string     `json:"Type"`
	CallChain string     `json:"CallChain"`
	ProcInfo  *struct {
		Name        string     `json:"Name"`
		Exe         string     `json:"Exe"`
		CommandLine string     `json:"CommandLine"`
		Username    string     `json:"Username"`
		CreateTime  FlexString `json:"CreateTime"`
	} `json:"ProcInfo"`
}

func mapNetstatEnriched(n netstatEnriched) []vars.ShallowRecord {
	record := vars.ShallowRecord{
		TimestampDesc:    "Process Started",
		EventType:        "Process Started with Network Connection",
		EventDescription: strings.TrimSpace(fmt.Sprintf("%v %v %v:%v -> %v:%v", n.Type, n.Status, n.Laddr, n.Lport, n.Raddr, n.Rport)),
		SourceIP:         n.Laddr,
		SourcePort:       string(n.Lport),
		DestinationHost:  n.Raddr,
		PID:              string(n.Pid),
		MetaData:         metadata("RemotePort", string(n.Rport), "CallChain", n.CallChain),
	}
	if n.ProcInfo != nil {
		record.Timestamp = parseTime(string(n.ProcInfo.CreateTime))
		record.ProcessPath = firstValue(n.ProcInfo.Exe, n.ProcInfo.Name)
		record.CommandLine = n.ProcInfo.CommandLine
		record.SourceUser = n.ProcInfo.Username
	}
	return []vars.ShallowRecord{record}
}

// Linux.Sys.Crontab/CronScripts - cron script files; the CronTabs source has no time and stays dump-only
type linuxCronScript struct {
	Mtime   FlexString `json:"Mtime"`
	OSPath  string     `json:"OSPath"`
	Content string     `json:"Content"`
}

func mapLinuxCronScript(c linuxCronScript) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(c.Mtime)),
		TimestampDesc:    "Modified",
		EventType:        "Cron Script Modified",
		EventDescription: "Cron script " + c.OSPath,
		SourceFile:       c.OSPath,
		MetaData:         metadata("Content", truncate(c.Content, 500)),
	}}
}

// Linux.Debian.Packages/Snaps - snap installs (dpkg's DebPackages source carries no time)
type linuxSnap struct {
	Name        string     `json:"Name"`
	Version     string     `json:"Version"`
	Publisher   string     `json:"Publisher"`
	Status      string     `json:"Status"`
	Channel     string     `json:"Channel"`
	InstalledAt FlexString `json:"InstalledAt"`
}

func mapLinuxSnap(s linuxSnap) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(s.InstalledAt)),
		TimestampDesc:    "Installed",
		EventType:        "Package Installed",
		EventDescription: strings.TrimSpace("Snap installed: " + s.Name + " " + s.Version),
		MetaData:         metadata("Publisher", s.Publisher, "Status", s.Status, "Channel", s.Channel),
	}}
}

// Linux.Sys.APTHistory (Exchange) - /var/log/apt/history.log transactions. Dates are the host's local time, no zone.
type linuxAPTHistory struct {
	OSPath string `json:"OSPath"`
	Event  struct {
		StartDate   string `json:"StartDate"`
		EndDate     string `json:"EndDate"`
		CommandLine string `json:"CommandLine"`
		RequestedBy string `json:"RequestedBy"`
		Install     string `json:"Install"`
		Remove      string `json:"Remove"`
		Upgrade     string `json:"Upgrade"`
		Purge       string `json:"Purge"`
	} `json:"Event"`
}

func mapLinuxAPTHistory(a linuxAPTHistory) []vars.ShallowRecord {
	e := a.Event
	action := "APT Transaction"
	for _, candidate := range []struct{ name, packages string }{{"Install", e.Install}, {"Upgrade", e.Upgrade}, {"Remove", e.Remove}, {"Purge", e.Purge}} {
		if candidate.packages != "" {
			action = "APT " + candidate.name
			break
		}
	}
	user, _, _ := strings.Cut(e.RequestedBy, " (") // "alice (1000)"
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(e.StartDate),
		TimestampDesc:    "Started (Local Time)",
		EventType:        action,
		EventDescription: e.CommandLine,
		SourceUser:       user,
		CommandLine:      e.CommandLine,
		EvidencePath:     a.OSPath,
		MetaData: metadata("RequestedBy", e.RequestedBy, "EndDate", e.EndDate, "Install", truncate(e.Install, 500),
			"Upgrade", truncate(e.Upgrade, 500), "Remove", truncate(e.Remove, 500), "Purge", truncate(e.Purge, 500)),
	}}
}

// Linux.Forensics.RecentlyUsed (Exchange) - GTK recently-used.xbel; Application* become arrays when several apps opened the file
type linuxRecentlyUsed struct {
	User            string     `json:"User"`
	FilePath        string     `json:"FilePath"`
	TimeAdded       FlexString `json:"TimeAdded"`
	TimeModified    FlexString `json:"TimeModified"`
	TimeVisited     FlexString `json:"TimeVisited"`
	MimeType        string     `json:"MimeType"`
	ApplicationName FlexString `json:"ApplicationName"`
	ApplicationExec FlexString `json:"ApplicationExec"`
	SourceFile      string     `json:"SourceFile"`
}

func mapLinuxRecentlyUsed(r linuxRecentlyUsed) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "Recently Used File",
		EventDescription: "Recently used: " + r.FilePath,
		SourceUser:       r.User,
		CommandLine:      string(r.ApplicationExec),
		SourceFile:       r.FilePath,
		EvidencePath:     r.SourceFile,
		MetaData:         metadata("Application", string(r.ApplicationName), "MimeType", r.MimeType),
	}
	records := fileTimes(base, string(r.TimeModified), string(r.TimeVisited), "", string(r.TimeAdded))
	for i := range records { // relabel the MACB slots with the xbel attribute names
		records[i].TimestampDesc = strings.NewReplacer("Accessed", "Visited", "Born", "Added").Replace(records[i].TimestampDesc)
	}
	return records
}

// Linux.Network.NM.Connections (Exchange) Connections/ActiveConnections - NetworkManager profiles, last activation time
type nmConnection struct {
	Name          string     `json:"Name"`
	UUID          string     `json:"UUID"`
	Type          string     `json:"Type"`
	Device        string     `json:"Device"`
	LastActivated FlexString `json:"LastActivated"`
}

func mapNMConnection(c nmConnection) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(c.LastActivated)),
		TimestampDesc:    "Last Activated",
		EventType:        "Network Connection Activated",
		EventDescription: strings.TrimSpace(fmt.Sprintf("%v connection %v on %v", c.Type, c.Name, c.Device)),
		DestinationHost:  c.Name,
		MetaData:         metadata("UUID", c.UUID, "Device", c.Device),
	}}
}

// Linux.Applications.Docker.Ps (Exchange) - Docker Engine /containers/json; Created is epoch seconds
type dockerPs struct {
	ID      string     `json:"Id"`
	Names   FlexString `json:"Names"`
	Image   string     `json:"Image"`
	Command string     `json:"Command"`
	Created FlexString `json:"Created"`
	State   string     `json:"State"`
	Status  string     `json:"Status"`
	Ports   FlexString `json:"Ports"`
}

func mapDockerPs(d dockerPs) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(d.Created)),
		TimestampDesc:    "Created",
		EventType:        "Container Created",
		EventDescription: strings.TrimSpace(fmt.Sprintf("Container %v (%v) from image %v", d.Names, d.State, d.Image)),
		ProcessPath:      d.Image,
		CommandLine:      d.Command,
		MetaData:         metadata("ID", d.ID, "Status", d.Status, "Ports", string(d.Ports)),
	}}
}

// Linux.Applications.WgetHSTS (Exchange) - hosts wget contacted over HTTPS
type wgetHSTS struct {
	Domain        string     `json:"Domain"`
	Port          FlexString `json:"Port"`
	IncSubdomains FlexString `json:"IncSubdomains"`
	Created       FlexString `json:"Created"`
	MaxAge        FlexString `json:"MaxAge"`
}

func mapWgetHSTS(w wgetHSTS) []vars.ShallowRecord {
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(w.Created)),
		TimestampDesc:    "Created",
		EventType:        "Wget HSTS Entry",
		EventDescription: "wget contacted " + w.Domain,
		DestinationHost:  w.Domain,
		MetaData:         metadata("Port", string(w.Port), "IncSubdomains", string(w.IncSubdomains), "MaxAge", string(w.MaxAge)),
	}}
}

// Linux.Detection.MemFD (Exchange) - processes running from memfd (fileless); glob rows over /proc/*/exe
type memFD struct {
	OSPath string     `json:"OSPath"`
	Mtime  FlexString `json:"Mtime"`
	Btime  FlexString `json:"Btime"`
	Data   struct {
		Link string `json:"Link"`
	} `json:"Data"`
}

func mapMemFD(m memFD) []vars.ShallowRecord {
	pid := ""
	if parts := strings.Split(strings.Trim(m.OSPath, "/"), "/"); len(parts) > 1 && parts[0] == "proc" {
		pid = parts[1]
	}
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(firstValue(string(m.Btime), string(m.Mtime))),
		TimestampDesc:    "Observed (/proc entry time)",
		EventType:        "Detection - MemFD Process",
		EventDescription: "Process running from memfd: " + m.Data.Link,
		ProcessPath:      m.Data.Link,
		PID:              pid,
		SourceFile:       m.OSPath,
	}}
}

// Generic.CommonLogFormat.AccessLogs (Exchange) - Apache/nginx access logs. Unparsed lines come through all-null.
type accessLog struct {
	Time           FlexString `json:"Time"`
	ClientIP       string     `json:"ClientIP"`
	RequestMethod  string     `json:"RequestMethod"`
	RequestURL     string     `json:"RequestURL"`
	HTTPVersion    string     `json:"HTTPVersion"`
	ResponseStatus FlexString `json:"ResponseStatus"`
	ResponseSize   FlexString `json:"ResponseSize"`
	Referer        string     `json:"Referer"`
	UserAgent      string     `json:"UserAgent"`
	OSPath         string     `json:"OSPath"`
}

func mapAccessLog(a accessLog) []vars.ShallowRecord {
	if vars.FormatTimestamp(parseTime(string(a.Time))) == "" {
		return nil
	}
	return []vars.ShallowRecord{{
		Timestamp:        parseTime(string(a.Time)),
		TimestampDesc:    "Request Logged",
		EventType:        "Web Request",
		EventDescription: strings.TrimSpace(fmt.Sprintf("%v %v %v", a.RequestMethod, a.RequestURL, a.ResponseStatus)),
		SourceIP:         a.ClientIP,
		EvidencePath:     a.OSPath,
		MetaData: metadata("HTTPVersion", a.HTTPVersion, "Size", string(a.ResponseSize), "Referer", strings.Trim(a.Referer, `"`),
			"UserAgent", strings.Trim(a.UserAgent, `"`)),
	}}
}

// Generic.Detection.Yara.Glob and Generic.Detection.WebShells/YaraHits - YARA hits on files, one row per MACB time
type yaraGlob struct {
	OSPath     string     `json:"OSPath"`
	Size       FlexString `json:"Size"`
	Mtime      FlexString `json:"Mtime"`
	Atime      FlexString `json:"Atime"`
	Ctime      FlexString `json:"Ctime"`
	Btime      FlexString `json:"Btime"`
	Rule       string     `json:"Rule"`
	Tags       FlexString `json:"Tags"`
	YaraString FlexString `json:"YaraString"`
	HitOffset  FlexString `json:"HitOffset"`
}

func mapYaraGlob(y yaraGlob) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "Detection - YARA",
		EventDescription: fmt.Sprintf("YARA rule %v matched %v", y.Rule, y.OSPath),
		SourceFile:       y.OSPath,
		MetaData:         metadata("Tags", string(y.Tags), "String", string(y.YaraString), "Offset", string(y.HitOffset), "Size", string(y.Size)),
	}
	return fileTimes(base, string(y.Mtime), string(y.Atime), string(y.Ctime), string(y.Btime))
}

// Generic.Detection.WebShells/FileSystemChanges - recently changed files under web roots
type webShellFileChange struct {
	OSPath string     `json:"OSPath"`
	Size   FlexString `json:"Size"`
	Mtime  FlexString `json:"Mtime"`
	Atime  FlexString `json:"Atime"`
	Ctime  FlexString `json:"Ctime"`
	Btime  FlexString `json:"Btime"`
}

func mapWebShellFileChange(w webShellFileChange) []vars.ShallowRecord {
	base := vars.ShallowRecord{
		EventType:        "Web Root File Change",
		EventDescription: w.OSPath,
		SourceFile:       w.OSPath,
		MetaData:         metadata("Size", string(w.Size)),
	}
	return fileTimes(base, string(w.Mtime), string(w.Atime), string(w.Ctime), string(w.Btime))
}

// truncate shortens s to at most n bytes (on a rune boundary), marking the cut
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
