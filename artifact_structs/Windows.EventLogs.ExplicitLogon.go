package artifact_structs

import (
	"fmt"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
)

// Windows.EventLogs.ExplicitLogon - Security 4648, a logon attempted with explicit credentials (runas, mapped drives, lateral movement).
// Timeline only: -artifactdump uses the generic parser so every EventData field is kept.
type Windows_EventLogs_ExplicitLogon struct {
	EventTime         time.Time  `json:"EventTime"`
	EventID           int        `json:"EventID"`
	EventRecordID     FlexString `json:"EventRecordID"`
	SubjectUserName   string     `json:"SubjectUserName"`
	SubjectDomainName string     `json:"SubjectDomainName"`
	TargetUserName    string     `json:"TargetUserName"`
	TargetDomainName  string     `json:"TargetDomainName"`
	TargetServerName  string     `json:"TargetServerName"`
	ProcessName       string     `json:"ProcessName"`
	EventData         struct {
		SubjectUserSid FlexString `json:"SubjectUserSid"`
		SubjectLogonId FlexString `json:"SubjectLogonId"`
		TargetInfo     FlexString `json:"TargetInfo"`
		ProcessId      FlexString `json:"ProcessId"`
		IpAddress      FlexString `json:"IpAddress"`
		IpPort         FlexString `json:"IpPort"`
	} `json:"EventData"`
}

func Process_Windows_EventLogs_ExplicitLogon(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	for _, line := range inputLines {
		tmp := Windows_EventLogs_ExplicitLogon{}
		if err := unmarshalLine(line, &tmp); err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		sourceHost := ""
		if ip := string(tmp.EventData.IpAddress); ip != "" && ip != "-" {
			sourceHost = fmt.Sprintf("%v:%v", ip, tmp.EventData.IpPort)
		}
		record := vars.ShallowRecord{
			Timestamp:        tmp.EventTime,
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        vars.ImplementedArtifacts[artifactName],
			EventDescription: "",
			SourceUser:       domainUser(tmp.SubjectDomainName, tmp.SubjectUserName),
			SourceHost:       sourceHost,
			DestinationUser:  domainUser(tmp.TargetDomainName, tmp.TargetUserName),
			DestinationHost:  tmp.TargetServerName,
			SourceFile:       "",
			MetaData: fmt.Sprintf("ProcessName: %v, ProcessId: %v, SubjectUserSid: %v, SubjectLogonId: %v, TargetInfo: %v, EventID: %v, EventRecordID: %v",
				tmp.ProcessName, tmp.EventData.ProcessId, tmp.EventData.SubjectUserSid, tmp.EventData.SubjectLogonId, tmp.EventData.TargetInfo, tmp.EventID, tmp.EventRecordID),
		}
		outputChannel <- record.StringArray()
	}
}

// domainUser joins DOMAIN\user, leaving out empty or "-" domains
func domainUser(domain string, user string) string {
	if user == "" || user == "-" {
		return ""
	}
	if domain == "" || domain == "-" {
		return user
	}
	return domain + `\` + user
}
