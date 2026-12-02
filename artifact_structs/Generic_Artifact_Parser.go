package artifact_structs

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/joeavanzato/velo-timeline-creator/helpers"
	"github.com/rs/zerolog"
	"io/fs"
	"slices"
	"strings"
)

// Get_Generic_Headers returns the union of flattened keys across every row of the file, so keys that only appear in
// later rows (e.g. nested EventData that varies per event) still get a column.
// ponytail: each generic file is still read twice in -artifactdump (headers here, in parallel, then parsing); growing
// headers while streaming would avoid the second read if that ever gets slow.
func Get_Generic_Headers(fullparse bool, fsys fs.FS, path string) ([]string, error) {
	keys := make([]string, 0)
	seen := make(map[string]struct{})
	f, err := fsys.Open(path)
	if err != nil {
		return keys, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), helpers.MaxJSONLineBytes)
	for scanner.Scan() {
		tmpMap, tmpErr := parseJSONtoMap(scanner.Text())
		if tmpErr != nil {
			// Bad rows are logged when the file is processed - they shouldn't stop the remaining rows contributing headers
			continue
		}
		keys = extractAllHeadersFromMap(tmpMap, keys, seen, "")
	}
	return keys, scanner.Err()
}

// TODO - Implement checking inside []interface{] to see if the objects are of type object and iterate down recursively through those
func extractAllHeadersFromMap(inputMap map[string]any, currentHeaders []string, seen map[string]struct{}, baseKey string) []string {
	// JSON unmarshaller uses the following rules when parsing a JSON strirng
	/*		bool, for JSON booleans
			float64, for JSON numbers
			string, for JSON strings
			[]interface{}, for JSON arrays
			map[string]interface{}, for JSON objects
			nil for JSON null*/
	// For all of these values except for map[string]interface{}, we can just store the key as normal - when it's a map[string]interface, we just recursively handle and build keys as required

	// Sorted so column order is stable between runs (map iteration order is random)
	names := make([]string, 0, len(inputMap))
	for k := range inputMap {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, name := range names {
		k := name
		if baseKey != "" {
			k = baseKey + "_" + k
		}
		// Objects are always walked - the same key may be null/scalar in one row and an object in another
		if nv, isMap := inputMap[name].(map[string]any); isMap {
			currentHeaders = extractAllHeadersFromMap(nv, currentHeaders, seen, k)
			continue
		}
		if _, exists := seen[k]; !exists {
			seen[k] = struct{}{}
			currentHeaders = append(currentHeaders, k)
		}
	}
	return currentHeaders
}

func buildRecordFromMap(inputMap map[string]any, keyIndex map[string]int, baseKey string, record []string) []string {

	for k, v := range inputMap {
		if baseKey != "" {
			k = baseKey + "_" + k
		}
		switch v.(type) {
		case map[string]interface{}:
			nv := v.(map[string]any)
			record = buildRecordFromMap(nv, keyIndex, k, record)
		default:
			// If it's a 'normal' field, then we just check key index and add to record
			if valueIndex, found := keyIndex[k]; found {
				if str, isString := v.(string); isString {
					record[valueIndex] = str // fast path - identical to fmt.Sprint for strings
				} else {
					record[valueIndex] = fmt.Sprint(v)
				}
			}
		}
	}
	return record
}

func parseJSONtoMap(input string) (map[string]any, error) {
	var result map[string]any
	decoder := json.NewDecoder(strings.NewReader(input))
	// Keep numbers verbatim - as float64 they print in exponent form (logon ID 23840707425 became 2.3840707425e+10)
	decoder.UseNumber()
	jsonErr := decoder.Decode(&result)
	if jsonErr != nil {
		return make(map[string]any), jsonErr
	}
	return result, nil
}

func Process_Generic_Artifact(artifactName string, clientIdentifier string, inputLines []string, outputChannel chan<- []string, arguments map[string]any, logger zerolog.Logger, keys []string) {
	// Receives lines from a file, unmarshalls to appropriate struct and sends the newly constructed array of ShallowRecords string to the output channel
	// For generic artifact, we build a slice of len(keys), then we walk the full record - if the current key exists, we find it's index and insert into the current record
	// -3 to account for the initial 3 headers we add to all artifact dumps
	keys = keys[3:]
	keyIndex := make(map[string]int, len(keys))
	for i, key := range keys {
		if _, exists := keyIndex[key]; !exists {
			keyIndex[key] = i
		}
	}
	for _, line := range inputLines {
		jsonMap, jsonParseErr := parseJSONtoMap(line)
		if jsonParseErr != nil {
			logger.Error().Err(jsonParseErr).Msgf("Failed to parse JSON line for %v (%v)", artifactName, clientIdentifier)
			continue
		}
		record := make([]string, len(keys))
		record = buildRecordFromMap(jsonMap, keyIndex, "", record)

		// We won't ever know which key represents timestamp or hostname for 'generic' parsed artifacts
		helpers.BuildAndSendArtifactRecord("", clientIdentifier, "", record, outputChannel)
		// We don't do 'super timeline' for 'generic' artifacts since we don't know their time fields, metadata, etc.
		// Headers are the union of keys across every row of every file mapped to this output, so rows are never misaligned
	}
}
