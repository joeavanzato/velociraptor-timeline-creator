package artifact_structs

import (
	"fmt"
	"github.com/joeavanzato/velo-timeline-creator/helpers"
	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
	"time"
)

type Exchange_Windows_EventLogs_Hayabusa struct {
	Timestamp      time.Time `json:"Timestamp"`
	RuleTitle      string    `json:"RuleTitle"`
	Level          string    `json:"Level"`
	Computer       string    `json:"Computer"`
	Channel        string    `json:"Channel"`
	EventID        any       `json:"EventID"`
	RecordID       any       `json:"RecordID"`
	Details        string    `json:"Details"`
	ExtraFieldInfo string    `json:"ExtraFieldInfo"`
	EventTime      time.Time `json:"EventTime"`
}

func (s Exchange_Windows_EventLogs_Hayabusa) StringArray() []string {
	return []string{s.Timestamp.String(), s.RuleTitle, s.Level, s.Computer, s.Channel, fmt.Sprint(s.EventID), fmt.Sprint(s.RecordID), s.Details, s.ExtraFieldInfo, s.EventTime.String()}
}

func (s Exchange_Windows_EventLogs_Hayabusa) GetHeaders() []string {
	return helpers.GetStructHeadersAsStringSlice(s)
}

func Process_Exchange_Windows_EventLogs_Hayabusa(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	// Receives lines from a file, unmarshalls to appropriate struct and sends the newly constructed array of ShallowRecords string to the output channel
	for _, line := range inputLines {
		tmp := Exchange_Windows_EventLogs_Hayabusa{}
		err := unmarshalLine(line, &tmp)
		if err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		if arguments["artifactdump"].(bool) {
			helpers.BuildAndSendArtifactRecord(tmp.Timestamp.String(), clientIdentifier, tmp.Computer, tmp.StringArray(), outputChannel)
			continue
		}
		tmp2 := vars.ShallowRecord{
			Timestamp:        tmp.Timestamp,
			TimestampDesc:    "Event Logged",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        vars.ImplementedArtifacts[artifactName],
			EventDescription: fmt.Sprintf("Rule: %v", tmp.RuleTitle),
			SourceUser:       "",
			DestinationUser:  "",
			DestinationHost:  "",
			SourceFile:       tmp.Channel,
			MetaData:         fmt.Sprintf("Level: %v, Details: %v", tmp.Level, tmp.Details),
		}
		outputChannel <- withCommonFields(tmp2, line).StringArray()
	}
}
