package artifact_structs

import (
	"fmt"
	"github.com/joeavanzato/velo-timeline-creator/helpers"
	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
	"time"
)

type Exchange_Windows_Sys_LoggedInUsers struct {
	LogonName      string    `json:"LogonName"`
	Domain         string    `json:"Domain"`
	LogonID        string    `json:"LogonId"`
	LogonType      int       `json:"LogonType"`
	StartTimestamp time.Time `json:"StartTimestamp"`
}

func (s Exchange_Windows_Sys_LoggedInUsers) StringArray() []string {
	return helpers.GetStructValuesAsStringSlice(s)
}

func (s Exchange_Windows_Sys_LoggedInUsers) GetHeaders() []string {
	return helpers.GetStructHeadersAsStringSlice(s)
}

func Process_Exchange_Windows_Sys_LoggedInUsers(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	// Receives lines from a file, unmarshalls to appropriate struct and sends the newly constructed array of ShallowRecords string to the output channel
	for _, line := range inputLines {
		tmp := Exchange_Windows_Sys_LoggedInUsers{}
		err := unmarshalLine(line, &tmp)
		if err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		if arguments["artifactdump"].(bool) {
			helpers.BuildAndSendArtifactRecord(tmp.StartTimestamp.String(), clientIdentifier, "", tmp.StringArray(), outputChannel)
			continue
		}

		tmp2 := vars.ShallowRecord{
			Timestamp:        tmp.StartTimestamp,
			TimestampDesc:    "Started",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        vars.ImplementedArtifacts[artifactName],
			EventDescription: "",
			SourceUser:       tmp.LogonName,
			SourceHost:       "",
			DestinationUser:  "",
			DestinationHost:  "",
			SourceFile:       "",
			MetaData:         fmt.Sprintf("LogonType: %v, Domain: %v, LogonID: %v", tmp.LogonType, tmp.Domain, tmp.LogonID),
		}
		outputChannel <- withCommonFields(tmp2, line).StringArray()
	}
}
