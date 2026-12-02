package main

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joeavanzato/velo-timeline-creator/artifact_structs"
	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
)

// testdata/encrypted_collection.zip was written with github.com/alexmullins/zip (the library Velociraptor's offline
// collector uses): outer zip of metadata.json + AES-256 encrypted, stored data.zip. Password: velociraptor
func TestEncryptedCollection(t *testing.T) {
	sources, err := discoverCollectionZip("testdata/encrypted_collection.zip", "velociraptor")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ArtifactSource{}
	for _, s := range sources {
		if s.Client != "tinyhost" {
			t.Errorf("client = %q, want tinyhost (from client_info.json)", s.Client)
		}
		got[s.Artifact+"|"+s.Source] = s
	}
	if len(got) != 2 {
		t.Fatalf("want 2 result files (index/uploads ignored), got %v", got)
	}
	recycle, ok := got["Windows.Forensics.RecycleBin|"]
	if _, ok2 := got["Generic.Client.Info|BasicInformation"]; !ok || !ok2 {
		t.Fatalf("artifact/source parsing wrong: %v", got)
	}
	body, err := fs.ReadFile(recycle.FS, recycle.Path)
	if err != nil || !strings.Contains(string(body), "2024-09-11T19:54:10Z") {
		t.Fatalf("decrypted content wrong: %q %v", body, err)
	}

	if _, err := discoverCollectionZip("testdata/encrypted_collection.zip", "wrong"); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := discoverCollectionZip("testdata/encrypted_collection.zip", ""); err == nil {
		t.Error("missing password not reported")
	}
}

func TestPBKDF2SHA1(t *testing.T) { // RFC 6070 vectors
	for iter, want := range map[int]string{1: "0c60c80f961f0e71f3a9b524af6012062fe037a6", 2: "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957", 4096: "4b007901b765489abead49d926f721d065a429c1"} {
		if got := hex.EncodeToString(pbkdf2SHA1([]byte("password"), []byte("salt"), iter, 20)); got != want {
			t.Errorf("iter %d: got %s want %s", iter, got, want)
		}
	}
}

func TestParseCollectionResultName(t *testing.T) {
	cases := map[string][2]string{
		"Windows.Forensics.SRUM%2FExecution Stats.json": {"Windows.Forensics.SRUM", "Execution Stats"},
		"Windows.Forensics.RecycleBin.json":             {"Windows.Forensics.RecycleBin", ""},
	}
	for in, want := range cases {
		if a, s := parseCollectionResultName(in); a != want[0] || s != want[1] {
			t.Errorf("%s -> (%q, %q), want %v", in, a, s, want)
		}
	}
}

// Two collections whose rows for the same generic artifact have different (and differently ordered) keys must still
// land in the right columns of the shared artifactdump CSV - including nested keys that only appear in a later row
// of a file, and a key that is null in one row and an object in another.
func TestArtifactDumpGenericColumnsAligned(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"hostA": `{"a":"1","b":"2","EventData":null}` + "\n" + `{"a":"5","EventData":{"X":"9","Nested":{"Y":"10"}}}` + "\n",
		"hostB": `{"c":"3","a":"4","LogonId":23840707425}` + "\n", // large numbers must not turn into 2.3840707425e+10
	}
	for host, body := range files {
		dir := filepath.Join(root, host, "results")
		os.MkdirAll(dir, 0777)
		os.WriteFile(filepath.Join(root, host, "client_info.json"), []byte(`{"Hostname":"`+host+`"}`), 0666)
		os.WriteFile(filepath.Join(dir, "Custom.Test.Generic.json"), []byte(body), 0666)
	}
	sources, err := DiscoverSources(root, "", zerolog.Nop())
	if err != nil || len(sources) != 2 {
		t.Fatalf("discovery: %v %v", sources, err)
	}

	cwd, _ := os.Getwd()
	defer os.Chdir(cwd)
	os.Chdir(root)
	args := map[string]any{"artifactdump": true, "mftlight": false, "mftfull": false, "writebuffer": 10, "maxgoperfile": 2, "batchsize": 10}
	SetupArtifactListenChannels(sources, zerolog.Nop(), args)

	f, err := os.Open(filepath.Join(root, "artifact_output", "Custom.Test.Generic.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("want header + 3 rows, got %v %v", rows, err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	for _, h := range []string{"a", "b", "c", "EventData", "EventData_X", "EventData_Nested_Y"} {
		if _, ok := col[h]; !ok {
			t.Fatalf("missing column %q in header %v", h, rows[0])
		}
	}
	// rows identified by their "a" value
	want := map[string]map[string]string{
		"1": {"ClientID": "hostA", "b": "2", "c": "", "EventData_X": "", "EventData_Nested_Y": ""},
		"5": {"ClientID": "hostA", "b": "", "c": "", "EventData_X": "9", "EventData_Nested_Y": "10"},
		"4": {"ClientID": "hostB", "b": "", "c": "3", "EventData_X": "", "EventData_Nested_Y": "", "LogonId": "23840707425"},
	}
	for _, row := range rows[1:] {
		expected, ok := want[row[col["a"]]]
		if !ok {
			t.Errorf("unexpected row (header %v): %v", rows[0], row)
			continue
		}
		for key, value := range expected {
			if got := row[col[key]]; got != value {
				t.Errorf("row a=%v column %v = %q, want %q (header %v, row %v)", row[col["a"]], key, got, value, rows[0], row)
			}
		}
	}
}

// Velociraptor emits some fields with varying JSON types - these rows used to fail to unmarshal and were dropped.
func TestAllUsersMixedUidTypes(t *testing.T) {
	for line, want := range map[string][2]string{
		`{"Uid":"18","Gid":"","Name":"SYSTEM"}`:     {"18", ""},
		`{"Uid":1234567,"Gid":513,"Name":"jdoe"}`:   {"1234567", "513"}, // not 1.234567e+06
		`{"Uid":null,"Gid":null,"Name":"orphaned"}`: {"", ""},
	} {
		var u artifact_structs.Windows_Sys_AllUsers
		if err := json.Unmarshal([]byte(line), &u); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		row := u.StringArray()
		if row[0] != want[0] || row[1] != want[1] {
			t.Errorf("%s: Uid/Gid = %q/%q, want %q/%q", line, row[0], row[1], want[0], want[1])
		}
	}
}

func TestWindowsInfoNetworkInfoObjectOrList(t *testing.T) {
	single := `{"Computer Info":{"Name":"HOST"},"Network Info":{"Caption":"nic0","IPAddresses":"10.0.0.1"}}`
	list := `{"Computer Info":{"Name":"HOST"},"Network Info":[{"Caption":"nic0","IPAddresses":["10.0.0.1","fe80::1"]},{"Caption":"nic1"}]}`
	for line, wantNICs := range map[string]int{single: 1, list: 2} {
		var w artifact_structs.Generic_Client_Info_WindowsInfo
		if err := json.Unmarshal([]byte(line), &w); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if len(w.NetworkInfo) != wantNICs || !strings.Contains(w.StringArray()[5], "Caption: nic0, IPAddresses: ") {
			t.Errorf("%s: got %d NICs, row %v", line, len(w.NetworkInfo), w.StringArray())
		}
	}
}

// runParser feeds JSONL lines through a timeline parser and returns the rows it emits.
func runParser(t *testing.T, parse func(string, string, []string, chan<- []string, map[string]any, zerolog.Logger), artifact string, lines ...string) [][]string {
	t.Helper()
	out := make(chan []string, 16)
	parse(artifact, "HOST1", lines, out, map[string]any{"artifactdump": false, "mftlight": false, "mftfull": true}, zerolog.Nop())
	close(out)
	rows := make([][]string, 0)
	for row := range out {
		rows = append(rows, row)
	}
	return rows
}

// expectColumns checks super-timeline cells by header name; a "~" prefix means "contains".
func expectColumns(t *testing.T, label string, row []string, want map[string]string) {
	t.Helper()
	index := map[string]int{}
	for i, h := range vars.BaseHeaders {
		index[h] = i
	}
	if len(row) != len(vars.BaseHeaders) {
		t.Fatalf("%s: row has %d cells, header has %d: %q", label, len(row), len(vars.BaseHeaders), row)
	}
	for column, value := range want {
		i, ok := index[column]
		if !ok {
			t.Fatalf("%s: unknown column %q", label, column)
		}
		if contains, isContains := strings.CutPrefix(value, "~"); isContains {
			if !strings.Contains(row[i], contains) {
				t.Errorf("%s: %s = %q, want it to contain %q", label, column, row[i], contains)
			}
		} else if row[i] != value {
			t.Errorf("%s: %s = %q, want %q", label, column, row[i], value)
		}
	}
}

func TestNewTimelineParsers(t *testing.T) {
	explicit := runParser(t, artifact_structs.Process_Windows_EventLogs_ExplicitLogon, "Windows.EventLogs.ExplicitLogon",
		`{"EventTime":"2025-02-24T05:48:32Z","EventID":4648,"EventRecordID":165858490,"SubjectUserName":"HOST1$","SubjectDomainName":"EU","TargetUserName":"svc","TargetDomainName":"EU.LOCAL","TargetServerName":"dc1","ProcessName":"C:\\x.exe","EventData":{"IpAddress":"-","IpPort":"-","ProcessId":"0x2a4","SubjectLogonId":"0x3e7"},"OSPath":"C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"}`)
	if len(explicit) != 1 {
		t.Fatalf("ExplicitLogon rows: %q", explicit)
	}
	expectColumns(t, "ExplicitLogon", explicit[0], map[string]string{
		"Timestamp": "2025-02-24T05:48:32.0000000Z", "Timestamp Description": "Event Logged", "Event ID": "4648",
		"Source User": `EU\HOST1$`, "Source IP": "", "Source Port": "", "Destination User": `EU.LOCAL\svc`, "Destination Host": "dc1",
		"Process Path": `C:\x.exe`, "PID": "0x2a4", "Logon ID": "0x3e7", "Evidence Path": `~Security.evtx`, "Metadata": "~EventRecordID: 165858490"})

	tasks := runParser(t, artifact_structs.Process_Windows_EventLogs_ScheduledTasks, "Windows.EventLogs.ScheduledTasks",
		`{"EventTime":"2025-02-11T14:14:51Z","Channel":"Microsoft-Windows-TaskScheduler/Operational","EventID":201,"EventRecordID":720035,"UserName":"N/A","TaskName":"\\T1","Message":"Task Scheduler successfully completed task\r\nmore","TaskAction":"N/A","EventData":{"UserContext":"EU\\bob","ResultCode":2147750687}}`,
		`{"EventTime":"2025-02-11T14:14:52Z","Channel":"x","EventID":129,"EventRecordID":1,"UserName":"N/A","TaskName":"\\T2","Message":"m","TaskAction":"N/A","EventData":{"Path":"taskhostw.exe","ProcessID":27500}}`)
	if len(tasks) != 2 {
		t.Fatalf("ScheduledTasks rows: %q", tasks)
	}
	expectColumns(t, "ScheduledTasks 201", tasks[0], map[string]string{
		"Event Type": "Action Completed (201)", "Event ID": "201", "Channel": "Microsoft-Windows-TaskScheduler/Operational",
		"Event Description": "Task Scheduler successfully completed task", "Source User": `EU\bob`, "Source File": `\T1`,
		"Metadata": "~ResultCode: 2147750687"})
	expectColumns(t, "ScheduledTasks 129", tasks[1], map[string]string{"Event Type": "Task Process Created (129)", "Process Path": "taskhostw.exe", "PID": "27500"})

	ual := runParser(t, artifact_structs.Process_Windows_Forensics_UserAccessLogs_Clients, "Windows.Forensics.UserAccessLogs",
		`{"RoleName":"File Server","TenantId":"{t}","TotalAccesses":79061,"InsertDate":"2025-01-01T00:00:02Z","LastAccess":"2025-02-24T10:26:54Z","AuthenticatedUserName":"eu\\bob","Address":"10.0.0.5"}`,
		`{"RoleName":"DHCP Server","TenantId":"{t}","TotalAccesses":3,"InsertDate":"2025-01-02T00:00:00Z","LastAccess":"","AuthenticatedUserName":"","Address":"10.0.0.6"}`)
	if len(ual) != 3 {
		t.Fatalf("UAL rows: %q", ual)
	}
	expectColumns(t, "UAL first", ual[0], map[string]string{"Event Type": "UAL First Access", "Timestamp Description": "First Seen", "Source IP": "10.0.0.5", "Source Host": ""})
	expectColumns(t, "UAL last", ual[1], map[string]string{"Event Type": "UAL Last Access", "Timestamp Description": "Last Seen", "Source User": `eu\bob`, "Metadata": "~TotalAccesses: 79061"})
	expectColumns(t, "UAL no last access", ual[2], map[string]string{"Event Type": "UAL First Access"})
	if strings.Contains(ual[0][len(ual[0])-1], "TotalAccesses") {
		t.Errorf("TotalAccesses must only be on the Last Access row: %q", ual[0])
	}

	// LogonSessions: list-valued fields become their unique values, host and IPs split
	sessions := runParser(t, artifact_structs.Process_Exchange_Windows_EventLogs_LogonSessions, "Windows.EventLogs.LogonSessions",
		`{"Start":"2025-02-23T12:57:35Z","End":"2025-02-23T12:57:36Z","Duration":0.5,"SourceHost":"dc1.local","SubjectUserName":["-"],"TargetUserName":["DC1$","DC1$"],"TargetDomainName":["EU.LOCAL","EU"],"TargetLogonId":[23840707425,23840707425],"LogonType":[3,3],"LogonProcessName":["Kerberos"],"IpAddress":["10.1.2.3"]}`)
	// the artifact's "SourceHost" is System.Computer - the host logged on to - so it is the Destination Host
	expectColumns(t, "LogonSessions", sessions[0], map[string]string{"Timestamp Description": "Started", "Source User": "", "Source Host": "",
		"Destination Host": "dc1.local", "Source IP": "10.1.2.3", "Destination User": "DC1$", "Logon ID": "23840707425", "Logon Type": "3"})

	// Windows.Timeline.MFT emits one row per $SI/$FN timestamp; the message says which. hostname is the collecting host.
	mft := runParser(t, artifact_structs.Process_Windows_Timeline_MFT, "Windows.Timeline.MFT",
		`{"event_time":"2024-01-01T00:00:00Z","hostname":"collector","message":"MFTEntry:5 $STANDARD_INFORMATION (0x10) LastRecordChange time"}`,
		`{"event_time":"2024-01-02T00:00:00Z","hostname":"collector","message":"MFTEntry:5 $FILE_NAME (0x30) Created time"}`)
	expectColumns(t, "MFT 0x10", mft[0], map[string]string{"Timestamp Description": "Entry Modified", "Source Host": ""})
	expectColumns(t, "MFT 0x30", mft[1], map[string]string{"Timestamp Description": "Created"})

	// Windows.Timeline.Prefetch: each run time is its own row (event_time), plus a Btime row
	pf := runParser(t, artifact_structs.Process_Windows_Timeline_Prefetch, "Windows.Timeline.Prefetch",
		`{"event_time":"2024-03-01T10:00:00Z","prefetch_mtime":"2024-03-05T10:00:00Z","message":"Evidence of Execution: C:\\x.exe Prefetch run count 2"}`,
		`{"event_time":"2024-03-02T10:00:00Z","prefetch_mtime":"2024-03-05T10:00:00Z","message":"Evidence of Execution: C:\\x.exe Prefetch run count 2"}`,
		`{"event_time":"2024-02-01T09:00:00Z","prefetch_mtime":"2024-03-05T10:00:00Z","message":"Evidence of Execution (Btime): C:\\x.exe Prefetch run count 2"}`)
	expectColumns(t, "Prefetch run 1", pf[0], map[string]string{"Timestamp": "2024-03-01T10:00:00.0000000Z", "Timestamp Description": "Executed"})
	expectColumns(t, "Prefetch run 2", pf[1], map[string]string{"Timestamp": "2024-03-02T10:00:00.0000000Z", "Timestamp Description": "Executed"})
	expectColumns(t, "Prefetch btime", pf[2], map[string]string{"Timestamp": "2024-02-01T09:00:00.0000000Z", "Timestamp Description": "Created"})
}

// The shared fill reads well-known keys from the raw row, never overrides a parser-set value, and skips OSPath where it
// names the subject file rather than the evidence.
func TestWithCommonFieldsViaParsers(t *testing.T) {
	// Pslist-style: Exe, Pid, CommandLine, nested Hash
	rows := runParser(t, artifact_structs.Process_Windows_EventLogs_AlternateLogon, "Windows.EventLogs.AlternateLogon",
		`{"EventTime":"2025-02-24T05:48:32Z","IpAddress":"10.9.8.7","Port":"51515","ProcessName":"lsass","Exe":"C:\\Windows\\System32\\lsass.exe","Pid":744,"CommandLine":"lsass.exe -x","Hash":{"MD5":"d41d8cd98f00b204e9800998ecf8427e","SHA256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"SubjectUserName":"a","TargetUserName":"b"}`)
	expectColumns(t, "AlternateLogon", rows[0], map[string]string{"Source IP": "10.9.8.7", "Source Port": "51515", "Process Path": `C:\Windows\System32\lsass.exe`,
		"PID": "744", "Command Line": "lsass.exe -x", "Hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})

	// Key scan: an escaped quote and a key-like value must not hide or fake a key; "-" placeholders set by the parser
	// blank; a non-digest "Hash" is ignored; MFT-style artifacts never take OSPath as evidence
	rows = runParser(t, artifact_structs.Process_Windows_EventLogs_AlternateLogon, "Windows.EventLogs.AlternateLogon",
		`{"EventTime":"2025-02-24T05:48:32Z","IpAddress":"-","Port":"-","Note":"say \"hi\": \"Pid\"","PID":12,"Hash":"6088f9d3-19d","OSPath":"C:\\x.evtx"}`)
	expectColumns(t, "AlternateLogon placeholders", rows[0], map[string]string{"Source IP": "", "Source Port": "", "PID": "12", "Hash": "", "Evidence Path": `C:\x.evtx`})
	rows = runParser(t, artifact_structs.Process_Windows_EventLogs_AlternateLogon, "Windows.EventLogs.AlternateLogon",
		`{"EventTime":"2025-02-24T05:48:32Z","Note":"\"Pid\": 5"}`)
	expectColumns(t, "AlternateLogon no keys", rows[0], map[string]string{"PID": ""})
	rows = runParser(t, artifact_structs.Process_Windows_EventLogs_AlternateLogon, "Windows.NTFS.MFT",
		`{"EventTime":"2025-02-24T05:48:32Z","OSPath":"C:\\Users\\a.txt"}`)
	expectColumns(t, "MFT-style artifact", rows[0], map[string]string{"Evidence Path": ""})
}

// Numbers landing in any-typed struct fields must print verbatim, not as float64 exponents (1234567 -> 1.234567e+06).
func TestParserAnyFieldNumbersVerbatim(t *testing.T) {
	out := make(chan []string, 1)
	artifact_structs.Process_Windows_Sys_AllUsers("Windows.Sys.AllUsers", "HOST1",
		[]string{`{"Uid":500,"Gid":513,"Name":"admin","Directory":1234567,"Data":{}}`}, out, map[string]any{"artifactdump": true}, zerolog.Nop())
	close(out)
	row := <-out
	headers := artifact_structs.Windows_Sys_AllUsers{}.GetHeaders()
	for i, h := range headers {
		if h == "Directory" && row[i+3] != "1234567" { // +3 for Time, ClientID, Hostname
			t.Errorf("Directory = %q, want 1234567 (row %q)", row[i+3], row)
		}
	}
}
