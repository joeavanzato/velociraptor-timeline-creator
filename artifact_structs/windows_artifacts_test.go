package artifact_structs

import (
	"strings"
	"testing"

	"github.com/joeavanzato/velo-timeline-creator/vars"
)

// One row per parser, shaped like real Velociraptor output: checks the row parses, how many timeline records it
// yields, and that the first record carries a time and the key detail.
func TestWindowsMappers(t *testing.T) {
	cases := []struct {
		key, line string
		records   int
		want      string // substring of the first record's description, process path, source file or metadata
	}{
		{"Windows.Forensics.Amcache/InventoryApplicationFile", `{"Timestamp":"2026-12-02T19:08:48Z","Name":"evil.exe","FullPath":"c:\\tmp\\evil.exe","SHA1":"0000aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"}`, 1, `c:\tmp\evil.exe`},
		{"Windows.Forensics.Amcache/InventoryApplicationFile", `{"Timestamp":"2026-12-02T19:08:48Z","Name":null,"FullPath":null,"SHA1":""}`, 0, ""},
		{"Windows.Forensics.BITS/Files", `{"SourceURL":"https://example.com/a.cab","DestFile":"C:\\Temp\\a.cab","CreationTime":"2026-11-30T22:40:28Z","OSPath":"C:\\ProgramData\\Microsoft\\Network\\Downloader\\qmgr.db"}`, 1, "https://example.com/a.cab"},
		{"Windows.Forensics.BITS/Jobs", `{"JobName":"Updater","Type":"Download","State":"Queued","NotifyCommand":"C:\\x.exe","NotifyArguments":"/y","CreationTime":"2026-12-02T03:14:04Z","ModificationTime":"2026-12-02T03:14:04Z","ErrorCount":"0"}`, 1, "Updater (Download, Queued)"},
		{"Windows.Forensics.JumpLists", `{"AutomaticDestinationsPath":"C:\\a.automaticDestinations-ms","Application":"Quick Access","LinkTarget":"C:\\notes.xml","CreationTime":"2026-12-02T13:14:16Z","AccessTime":"2026-12-02T16:54:47Z","WriteTime":"2026-12-02T14:21:35Z","_StringData":{"Arguments":null},"_ExtraData":{"TrackerData":{"MachineID":"host1"}}}`, 3, `C:\notes.xml`},
		{"Windows.Forensics.MPLog/Blocks", `{"Type":"BMTelemetry","Fields":{"ProcessID":"604","ProcessCreationTime":"134406546941506216","CreationTime":"12-02-2026 03:14:16","ImagePath":"C:\\Windows\\System32\\svchost.exe","Taint Info":"Friendly: Y"}}`, 1, "svchost.exe"},
		{"Windows.Forensics.MPLog/Blocks", `{"Type":"BMTelemetry","Fields":{"ProcessCreationTime":"134406546941506216","ImagePath":"C:\\a.exe"}}`, 1, "a.exe"}, // FILETIME fallback
		{"Windows.Forensics.MPLog/Lines", `{"Timestamp":"2026-12-02T03:13:50.624Z","Type":"OriginalFileName","Details":{"OriginalFileName":"powershell.exe","Path":"c:\\windows\\powershell.exe"},"Line":"2026-12-02T03:13:50.624 Engine:Setting original file name"}`, 1, "Engine:Setting original file name"},
		{"Windows.Forensics.NotepadParser/TabState", `{"OSPath":"C:\\TabState\\1.bin","Mtime":"2026-12-02T23:50:02.7734193Z","EditedFile":"C:\\Windows\\System32\\drivers\\etc\\hosts","EditTimestamp":null,"Content":"secret"}`, 1, "hosts"},
		{"Windows.Forensics.NotepadParser/WindowState", `{"OSPath":"C:\\WindowState\\1.bin","Mtime":"2026-12-02T23:50:02.7808701Z","Tabs":["A","B"],"ActiveTab":1}`, 1, "Tabs: A, B"},
		{"Windows.Forensics.Prefetch", `{"Executable":"AI.EXE","LastRunTimes":["2026-12-02T20:14:29Z","2026-12-02T19:15:05Z"],"RunCount":4,"ExecutableDosPath":"C:\\PROGRAM FILES\\AI.EXE","CreationTime":"2026-12-02T19:15:13.5663643Z"}`, 3, `C:\PROGRAM FILES\AI.EXE`},
		{"Windows.NTFS.ADSHunter", `{"OSPath":"\\\\.\\C:\\a.csv:Zone.Identifier","AdsName":"Zone.Identifier","HostObject":"\\\\.\\C:\\a.csv","Size":112,"HostTimestampsSI":{"Mtime":"2026-12-02T20:04:28Z","Atime":"2026-12-02T20:13:31Z","Ctime":"2026-12-02T20:13:30Z","Btime":"2026-12-02T20:13:30Z"},"AdsContent":"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=http://127.0.0.1:65419/download/x.csv\u0000"}`, 3, "Zone.Identifier on"},
		{"Windows.NTFS.I30/AnalyzeI30", `{"OSPath":"\\\\.\\C:\\Users","Name":"gone.txt","IsSlack":true,"Mtime":"2026-12-02T04:52:09Z","Atime":"2026-12-02T04:52:09Z","Ctime":"2026-12-02T04:52:09Z","Btime":"2026-12-01T04:52:09Z"}`, 2, "slack"},
		{"Windows.Registry.Hunter/Results", `{"Description":"Run (NTUSER)","Category":"Autoruns","OSPath":"HKEY_USERS\\x\\Run\\OneDrive","Mtime":"2026-12-02T19:08:40Z","_RawData":"OneDrive.exe /background","Details":{"Name":"OneDrive","Stat":{"Size":1}}}`, 1, "OneDrive.exe /background"},
		{"Windows.Registry.TaskCache", `{"TaskName":"\\Updater","Actions":[{"Type":"Exec","Command":"C:\\u.exe","Arguments":"/c"}],"Created":"2026-12-02T04:53:54Z","LastRun":"2026-12-02T14:39:53Z","LastSuccessfulRun":"2026-12-02T03:14:29Z","TaskMissing":true}`, 3, `C:\u.exe`},
		{"Windows.Sys.AppcompatShims", `{"Executable":"game.exe","DatabasePath":"C:\\WINDOWS\\AppPatch\\CustomSDB\\x.sdb","DatabaseInstallTimeStamp":"1796217833.8609276"}`, 1, "Shim for game.exe"},
		{"Windows.System.AppCompatPCAExtend/AppLaunchDic", `{"SourceFile":"C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt","ExePath":"D:\\setup.exe","LastExecuted":"2026-12-02 03:15:28.513"}`, 1, `D:\setup.exe`},
		{"Windows.System.AppCompatPCAExtend/GeneralDB", `{"SourceFile":"C:\\pca\\PcaGeneralDb0.txt","RuntimeTimestamp":"2026-12-02 03:16:55.126","RunStatusLabel":"Abnormal Exit","ExePath":"\\setup.exe","Status":"Abnormal process exit with code 0xbc2"}`, 1, "Abnormal process exit"},
		{"Windows.Triage.Targets/Uploads", `{"SourceFile":"\\\\.\\C:\\$Boot","FileSize":8192,"Created":"2026-12-02T04:44:34.7223438Z","Changed":"2026-12-02T04:44:34.7223438Z","Modified":"2026-12-02T04:44:34.7223438Z","LastAccessed":"2026-12-02T04:44:34.7223438Z","Upload":{"sha256":"468f1638dfdf03d27cdd0554b6a4d2a335a2dea430e1b79efa89b67b85d3e282"}}`, 1, "$Boot"},
	}
	for _, c := range cases {
		records, err := unixTimelineMappers[c.key](c.line)
		if err != nil {
			t.Errorf("%s: %v", c.key, err)
			continue
		}
		if len(records) != c.records {
			t.Errorf("%s: got %d records, want %d: %+v", c.key, len(records), c.records, records)
			continue
		}
		if c.records == 0 {
			continue
		}
		r := records[0]
		if vars.FormatTimestamp(r.Timestamp) == "" || r.TimestampDesc == "" {
			t.Errorf("%s: missing timestamp: %+v", c.key, r)
		}
		if !strings.Contains(r.EventDescription+"|"+r.ProcessPath+"|"+r.SourceFile+"|"+r.MetaData, c.want) {
			t.Errorf("%s: %q not found in %+v", c.key, c.want, r)
		}
	}
}

func TestWindowsMapperDetails(t *testing.T) {
	r, _ := unixTimelineMappers["Windows.Forensics.Amcache/InventoryApplicationFile"](`{"Timestamp":"2026-12-02T19:08:48Z","FullPath":"c:\\e.exe","SHA1":"0000aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"}`)
	if r[0].Hash != "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d" {
		t.Errorf("amcache sha1 prefix not stripped: %q", r[0].Hash)
	}
	r, _ = unixTimelineMappers["Windows.NTFS.ADSHunter"](`{"AdsContent":"[ZoneTransfer]\r\nHostUrl=http://evil.example/x.csv\u0000","HostTimestampsSI":{"Mtime":"2026-12-02T20:04:28Z"}}`)
	if r[0].DestinationHost != "evil.example" {
		t.Errorf("zone identifier host: %q", r[0].DestinationHost)
	}
	r, _ = unixTimelineMappers["Windows.Forensics.MPLog/Blocks"](`{"Type":"X","Fields":{"ProcessCreationTime":"134406546941506216"}}`)
	if got := vars.FormatTimestamp(r[0].Timestamp); !strings.HasPrefix(got, "2026-12-02T03:") {
		t.Errorf("filetime fallback: %q", got)
	}
	// Prefetch creation equal to a run time merges into one record
	r, _ = unixTimelineMappers["Windows.Forensics.Prefetch"](`{"Executable":"A.EXE","LastRunTimes":["2026-12-02T19:15:05Z"],"CreationTime":"2026-12-02T19:15:05Z"}`)
	if len(r) != 1 || r[0].TimestampDesc != "Executed, Prefetch Created" {
		t.Errorf("merge: %+v", r)
	}
	if !HasNoTimelineData("Windows.Registry.Hunter", "Rules") || HasNoTimelineData("Windows.Registry.Hunter", "Results") {
		t.Error("HasNoTimelineData")
	}
}
