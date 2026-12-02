package artifact_structs

import (
	"fmt"
	"github.com/joeavanzato/velo-timeline-creator/helpers"
	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
	"strconv"
	"time"
)

type Windows_Forensics_RDPCache struct {
	OSPath string    `json:"OSPath"`
	Size   int       `json:"Size"`
	Mtime  time.Time `json:"Mtime"`
	Atime  time.Time `json:"Atime"`
	Ctime  time.Time `json:"Ctime"`
	Btime  time.Time `json:"Btime"`
}

func (s Windows_Forensics_RDPCache) StringArray() []string {
	return []string{s.OSPath, strconv.Itoa(s.Size), s.Mtime.String(), s.Atime.String(), s.Ctime.String(), s.Btime.String()}
}

func (s Windows_Forensics_RDPCache) GetHeaders() []string {
	return helpers.GetStructHeadersAsStringSlice(s)
}

func Process_Windows_Forensics_RDPCache(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	// Receives lines from a file, unmarshalls to appropriate struct and sends the newly constructed array of ShallowRecords string to the output channel
	for _, line := range inputLines {
		tmp := Windows_Forensics_RDPCache{}
		err := unmarshalLine(line, &tmp)
		if err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		if arguments["artifactdump"].(bool) {
			helpers.BuildAndSendArtifactRecord(tmp.Atime.String(), clientIdentifier, "", tmp.StringArray(), outputChannel)
			continue
		}
		tmp2 := vars.ShallowRecord{
			Timestamp:        tmp.Atime,
			TimestampDesc:    "Accessed",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        vars.ImplementedArtifacts[artifactName],
			EventDescription: "",
			SourceUser:       "",
			SourceHost:       "",
			DestinationUser:  "",
			DestinationHost:  "",
			SourceFile:       tmp.OSPath,
			MetaData:         fmt.Sprintf("Modified: %v, Changed: %v, Birthed: %v", tmp.Mtime, tmp.Ctime, tmp.Btime),
		}
		outputChannel <- withCommonFields(tmp2, line).StringArray()
	}
}
