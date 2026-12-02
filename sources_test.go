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
	parse(artifact, "HOST1", lines, out, map[string]any{"artifactdump": false}, zerolog.Nop())
	close(out)
	rows := make([][]string, 0)
	for row := range out {
		rows = append(rows, row)
	}
	return rows
}

// Super-timeline columns: 0 Timestamp, 3 EventType, 4 Description, 5 SourceUser, 6 SourceHost, 7 DestUser, 8 DestHost, 9 SourceFile, 10 Metadata
func TestNewTimelineParsers(t *testing.T) {
	explicit := runParser(t, artifact_structs.Process_Windows_EventLogs_ExplicitLogon, "Windows.EventLogs.ExplicitLogon",
		`{"EventTime":"2025-02-24T05:48:32Z","EventID":4648,"EventRecordID":165858490,"SubjectUserName":"HOST1$","SubjectDomainName":"EU","TargetUserName":"svc","TargetDomainName":"EU.LOCAL","TargetServerName":"dc1","ProcessName":"C:\\x.exe","EventData":{"IpAddress":"-","IpPort":"-"}}`)
	if len(explicit) != 1 || explicit[0][5] != `EU\HOST1$` || explicit[0][6] != "" || explicit[0][7] != `EU.LOCAL\svc` || !strings.Contains(explicit[0][10], "EventRecordID: 165858490") {
		t.Errorf("ExplicitLogon row: %q", explicit)
	}

	tasks := runParser(t, artifact_structs.Process_Windows_EventLogs_ScheduledTasks, "Windows.EventLogs.ScheduledTasks",
		`{"EventTime":"2025-02-11T14:14:51Z","Channel":"Microsoft-Windows-TaskScheduler/Operational","EventID":201,"EventRecordID":720035,"UserName":"N/A","TaskName":"\\T1","Message":"Task Scheduler successfully completed task\r\nmore","TaskAction":"N/A","EventData":{"UserContext":"EU\\bob","ResultCode":2147750687}}`,
		`{"EventTime":"2025-02-11T14:14:52Z","Channel":"x","EventID":999,"EventRecordID":1,"UserName":"N/A","TaskName":"\\T2","Message":"m","TaskAction":"N/A","EventData":{}}`)
	if len(tasks) != 2 || tasks[0][3] != "Action Completed (201)" || tasks[0][4] != "Task Scheduler successfully completed task" || tasks[0][5] != `EU\bob` ||
		tasks[0][9] != `\T1` || !strings.Contains(tasks[0][10], "ResultCode: 2147750687") || !strings.Contains(tasks[0][10], "EventRecordID: 720035") || tasks[1][3] != "Scheduled Task Event (999)" {
		t.Errorf("ScheduledTasks rows: %q", tasks)
	}

	ual := runParser(t, artifact_structs.Process_Windows_Forensics_UserAccessLogs_Clients, "Windows.Forensics.UserAccessLogs",
		`{"RoleName":"File Server","TenantId":"{t}","TotalAccesses":79061,"InsertDate":"2025-01-01T00:00:02Z","LastAccess":"2025-02-24T10:26:54Z","AuthenticatedUserName":"eu\\bob","Address":"10.0.0.5"}`,
		`{"RoleName":"DHCP Server","TenantId":"{t}","TotalAccesses":3,"InsertDate":"2025-01-02T00:00:00Z","LastAccess":"","AuthenticatedUserName":"","Address":"10.0.0.6"}`)
	if len(ual) != 3 || ual[0][3] != "UAL First Access" || strings.Contains(ual[0][10], "TotalAccesses") || ual[1][3] != "UAL Last Access" ||
		!strings.Contains(ual[1][10], "TotalAccesses: 79061") || ual[1][5] != `eu\bob` || ual[1][6] != "10.0.0.5" || ual[2][3] != "UAL First Access" {
		t.Errorf("UAL rows: %q", ual)
	}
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
