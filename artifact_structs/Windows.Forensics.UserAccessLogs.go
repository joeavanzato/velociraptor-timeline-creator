package artifact_structs

import (
	"fmt"
	"time"

	"github.com/joeavanzato/velo-timeline-creator/vars"
	"github.com/rs/zerolog"
)

// Windows.Forensics.UserAccessLogs (UAL, Windows Server). Only Clients and SystemIdentity carry timestamps; RoleIds,
// Chained Databases and Uploads are dump-only. Timeline only: -artifactdump uses the generic parser for every source.

// One row per user + address + server role per database year
type Windows_Forensics_UserAccessLogs_Clients struct {
	RoleName              string     `json:"RoleName"`
	TenantID              string     `json:"TenantId"`
	TotalAccesses         FlexString `json:"TotalAccesses"`
	InsertDate            string     `json:"InsertDate"`
	LastAccess            string     `json:"LastAccess"`
	AuthenticatedUserName string     `json:"AuthenticatedUserName"`
	Address               string     `json:"Address"`
	OSPath                string     `json:"_OSPath"`
}

// Emits two events per client: first seen (InsertDate) and last seen (LastAccess). The database path is left out so
// the identical copies UAL keeps across Current.mdb and its {GUID}.mdb snapshots collapse in the writer's dedupe;
// TotalAccesses is only on the last-seen row because older snapshots carry a lower count for the same first-seen time.
func Process_Windows_Forensics_UserAccessLogs_Clients(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	for _, line := range inputLines {
		tmp := Windows_Forensics_UserAccessLogs_Clients{}
		if err := unmarshalLine(line, &tmp); err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		events := []struct {
			when, timestampDesc, eventType, meta string
		}{
			{tmp.InsertDate, "First Seen", "UAL First Access", fmt.Sprintf("Role: %v, TenantId: %v", tmp.RoleName, tmp.TenantID)},
			{tmp.LastAccess, "Last Seen", "UAL Last Access", fmt.Sprintf("Role: %v, TenantId: %v, TotalAccesses: %v", tmp.RoleName, tmp.TenantID, tmp.TotalAccesses)},
		}
		for _, event := range events {
			timestamp, err := time.Parse(time.RFC3339, event.when)
			if err != nil {
				continue // no usable time for this half of the row
			}
			record := vars.ShallowRecord{
				Timestamp:        timestamp,
				TimestampDesc:    event.timestampDesc,
				Computer:         clientIdentifier,
				Artifact:         artifactName,
				EventType:        event.eventType,
				EventDescription: "",
				SourceUser:       tmp.AuthenticatedUserName,
				SourceIP:         tmp.Address,
				EvidencePath:     parentDirectory(tmp.OSPath), // the folder, not the .mdb, so snapshot copies collapse
				DestinationUser:  "",
				DestinationHost:  "",
				SourceFile:       "",
				MetaData:         event.meta,
			}
			outputChannel <- withCommonFields(record, line).StringArray()
		}
	}
}

// One row per system identity UAL recorded - SystemDNSHostName can reveal a host's earlier name
type Windows_Forensics_UserAccessLogs_SystemIdentity struct {
	CreationTime       string     `json:"CreationTime"`
	SystemDNSHostName  string     `json:"SystemDNSHostName"`
	SystemDomainName   string     `json:"SystemDomainName"`
	OSMajor            FlexString `json:"OSMajor"`
	OSMinor            FlexString `json:"OSMinor"`
	OSBuildNumber      FlexString `json:"OSBuildNumber"`
	OSSerialNumber     string     `json:"OSSerialNumber"`
	OSLastBootUpTime   string     `json:"OSLastBootUpTime"`
	SystemManufacturer string     `json:"SystemManufacturer"`
	SystemProductName  string     `json:"SystemProductName"`
	SystemSerialNumber string     `json:"SystemSerialNumber"`
	SystemSMBIOSUUID   string     `json:"SystemSMBIOSUUID"`
	MaximumMemory      FlexString `json:"MaximumMemory"`
}

func Process_Windows_Forensics_UserAccessLogs_SystemIdentity(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger) {
	for _, line := range inputLines {
		tmp := Windows_Forensics_UserAccessLogs_SystemIdentity{}
		if err := unmarshalLine(line, &tmp); err != nil {
			logger.Error().Msg(err.Error())
			continue
		}
		timestamp, err := time.Parse(time.RFC3339, tmp.CreationTime)
		if err != nil {
			continue
		}
		record := vars.ShallowRecord{
			Timestamp:        timestamp,
			TimestampDesc:    "Created",
			Computer:         clientIdentifier,
			Artifact:         artifactName,
			EventType:        "UAL System Identity Recorded",
			EventDescription: "",
			SourceUser:       "",
			DestinationUser:  "",
			DestinationHost:  "",
			SourceFile:       "",
			MetaData: fmt.Sprintf("Hostname: %v, Domain: %v, OS: %v.%v.%v, OSSerialNumber: %v, LastBootUpTime: %v, Manufacturer: %v, Product: %v, SerialNumber: %v, SMBIOSUUID: %v, MaximumMemory: %v",
				tmp.SystemDNSHostName, tmp.SystemDomainName, tmp.OSMajor, tmp.OSMinor, tmp.OSBuildNumber, tmp.OSSerialNumber, tmp.OSLastBootUpTime,
				tmp.SystemManufacturer, tmp.SystemProductName, tmp.SystemSerialNumber, tmp.SystemSMBIOSUUID, tmp.MaximumMemory),
		}
		outputChannel <- withCommonFields(record, line).StringArray()
	}
}
