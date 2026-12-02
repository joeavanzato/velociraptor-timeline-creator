package artifact_structs

import (
	"fmt"
	"strings"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
)

// Windows.EventLogs.ScheduledTasks - Microsoft-Windows-TaskScheduler/Operational events (plus Security 4698-4702).
// Every event goes to the timeline, labelled by EventID so routine start/complete noise is easy to filter.
// Timeline only: -artifactdump uses the generic parser so every EventData field is kept.
type Windows_EventLogs_ScheduledTasks struct {
	EventTime     time.Time             `json:"EventTime"`
	Channel       string                `json:"Channel"`
	EventID       int                   `json:"EventID"`
	EventRecordID FlexString            `json:"EventRecordID"`
	UserName      string                `json:"UserName"`
	TaskName      string                `json:"TaskName"`
	Message       string                `json:"Message"`
	TaskAction    string                `json:"TaskAction"`
	EventData     map[string]FlexString `json:"EventData"` // FlexString keeps numbers like ResultCode verbatim
}

var scheduledTaskEventNames = map[int]string{
	100: "Task Started", 101: "Task Start Failed", 102: "Task Completed", 103: "Task Instance Start Failed",
	106: "Task Registered", 107: "Task Triggered (Schedule)", 108: "Task Triggered (Event)", 109: "Task Triggered (Registration)",
	110: "Task Triggered (User)", 111: "Task Terminated", 118: "Task Triggered (Boot)", 119: "Task Triggered (Logon)",
	129: "Task Process Created", 140: "Task Updated", 141: "Task Deleted", 142: "Task Disabled",
	200: "Action Started", 201: "Action Completed", 202: "Action Failed", 203: "Action Launch Failed",
	322: "Launch Ignored (Instance Running)", 324: "Instance Queued", 325: "Launch Request Queued",
	329: "Task Terminated (Timeout)", 330: "Task Stopped (User Request)",
	4698: "Task Created (Security)", 4699: "Task Deleted (Security)", 4700: "Task Enabled (Security)",
	4701: "Task Disabled (Security)", 4702: "Task Updated (Security)",
}

// EventData fields worth surfacing, in output order. TaskContent (4698/4702) is the task XML, including the command.
var scheduledTaskMetaFields = []string{"InstanceId", "TaskInstanceId", "ActionName", "Path", "ProcessID", "ResultCode", "UserContext", "TaskContent"}

func Process_Windows_EventLogs_ScheduledTasks(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	for _, line := range inputLines {
		tmp := Windows_EventLogs_ScheduledTasks{}
		if err := unmarshalLine(line, &tmp); err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		eventName, known := scheduledTaskEventNames[tmp.EventID]
		if !known {
			eventName = "Scheduled Task Event"
		}
		meta := make([]string, 0, len(scheduledTaskMetaFields)+2)
		if tmp.TaskAction != "" && tmp.TaskAction != "N/A" {
			meta = append(meta, "TaskAction: "+tmp.TaskAction)
		}
		for _, field := range scheduledTaskMetaFields {
			if value := string(tmp.EventData[field]); value != "" {
				meta = append(meta, field+": "+singleLine(value))
			}
		}
		// EventRecordID keeps distinct events that share a second and message from collapsing in the writer's dedupe
		meta = append(meta, "Channel: "+tmp.Channel, "EventRecordID: "+string(tmp.EventRecordID))
		record := vars.ShallowRecord{
			Timestamp:        tmp.EventTime,
			TimestampDesc:    "Event Logged",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        fmt.Sprintf("%v (%v)", eventName, tmp.EventID),
			EventDescription: firstLine(tmp.Message),
			SourceUser:       scheduledTaskUser(tmp),
			SourceHost:       "",
			DestinationUser:  "",
			DestinationHost:  "",
			SourceFile:       tmp.TaskName,
			ProcessPath:      string(tmp.EventData["Path"]), // the process a task launched (event 129)
			MetaData:         strings.Join(meta, ", "),
		}
		outputChannel <- withCommonFields(record, line).StringArray()
	}
}

// scheduledTaskUser picks the first real user the event names - UserName is "N/A" for most engine events
func scheduledTaskUser(s Windows_EventLogs_ScheduledTasks) string {
	for _, candidate := range []string{s.UserName, string(s.EventData["UserContext"]), string(s.EventData["UserName"]),
		domainUser(string(s.EventData["SubjectDomainName"]), string(s.EventData["SubjectUserName"]))} {
		if candidate != "" && candidate != "N/A" {
			return candidate
		}
	}
	return ""
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
