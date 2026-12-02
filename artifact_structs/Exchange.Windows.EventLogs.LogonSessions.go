package artifact_structs

import (
	"fmt"
	"github.com/joeavanzato/velo-timeline-creator/helpers"
	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
	"time"
)

type Exchange_Windows_EventLogs_LogonSessions struct {
	Start             time.Time `json:"Start"`
	End               time.Time `json:"End"`
	Duration          float64   `json:"Duration"`
	SourceHost        string    `json:"SourceHost"`
	SubjectUserSid    []string  `json:"SubjectUserSid"`
	SubjectUserName   []string  `json:"SubjectUserName"`
	SubjectDomainName []string  `json:"SubjectDomainName"`
	TargetUserName    []string  `json:"TargetUserName"`
	TargetDomainName  []string  `json:"TargetDomainName"`
	TargetLogonID     []int64   `json:"TargetLogonId"`
	LogonType         []int     `json:"LogonType"`
	LogonProcessName  []string  `json:"LogonProcessName"`
	ProcessName       []string  `json:"ProcessName"`
	IPAddress         []string  `json:"IpAddress"`
}

func (s Exchange_Windows_EventLogs_LogonSessions) StringArray() []string {
	return []string{s.Start.String(), s.End.String(), floatString(s.Duration), s.SourceHost, fmt.Sprint(s.SubjectUserSid), fmt.Sprint(s.SubjectUserName),
		fmt.Sprint(s.SubjectDomainName), fmt.Sprint(s.TargetUserName), fmt.Sprint(s.TargetDomainName), fmt.Sprint(s.TargetLogonID),
		fmt.Sprint(s.LogonType), fmt.Sprint(s.LogonProcessName), fmt.Sprint(s.ProcessName), fmt.Sprint(s.IPAddress)}
}

func (s Exchange_Windows_EventLogs_LogonSessions) GetHeaders() []string {
	return helpers.GetStructHeadersAsStringSlice(s)
}

func Process_Exchange_Windows_EventLogs_LogonSessions(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	// Receives lines from a file, unmarshalls to appropriate struct and sends the newly constructed array of ShallowRecords string to the output channel
	for _, line := range inputLines {
		tmp := Exchange_Windows_EventLogs_LogonSessions{}
		err := unmarshalLine(line, &tmp)
		if err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		if arguments["artifactdump"].(bool) {
			helpers.BuildAndSendArtifactRecord(tmp.Start.String(), clientIdentifier, "", tmp.StringArray(), outputChannel)
			continue
		}
		tmp2 := vars.ShallowRecord{
			Timestamp:        tmp.Start,
			TimestampDesc:    "Started",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        vars.ImplementedArtifacts[artifactName],
			EventDescription: "",
			SourceUser:       JoinUnique(tmp.SubjectUserName),
			SourceIP:         JoinUnique(tmp.IPAddress),
			DestinationUser:  JoinUnique(tmp.TargetUserName),
			DestinationHost:  tmp.SourceHost, // the artifact names System.Computer "SourceHost" - it is the logon target
			SourceFile:       "",
			// TargetLogonId keeps distinct sessions that share a start second, user and IP from collapsing in the writer's dedupe
			MetaData: fmt.Sprintf("LogonProcess: %v, LogonType: %v, TargetDomain: %v, TargetLogonId: %v, End: %v, Duration: %v",
				tmp.LogonProcessName, tmp.LogonType, tmp.TargetDomainName, tmp.TargetLogonID, tmp.End, floatString(tmp.Duration)),
		}
		outputChannel <- withCommonFields(tmp2, line).StringArray()
	}
}
