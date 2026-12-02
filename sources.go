package main

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
)

// ArtifactSource is a single JSONL result file, wherever it lives: a server datastore, an offline collection zip
// (optionally password encrypted) or an extracted offline collection directory.
type ArtifactSource struct {
	FS       fs.FS
	Path     string // slash-separated path inside FS
	Root     string // datastore dir, collection zip or collection dir - for logging only
	Client   string // datastore client ID (C.xxx) or offline collection hostname
	Artifact string // e.g. Windows.Forensics.SRUM
	Source   string // e.g. "Application Resource Usage"; "" for artifacts without named sources
}

func (s ArtifactSource) String() string {
	return filepath.Join(s.Root, filepath.FromSlash(s.Path))
}

// DiscoverSources accepts any of:
//   - a Velociraptor server datastore directory (contains clients/)
//   - a single offline collection zip, optionally password encrypted
//   - an extracted offline collection directory (contains results/)
//   - a directory containing any number of offline collection zips and/or extracted collection directories
//
// ponytail: opened zip handles stay open until process exit, which happens right after processing.
func DiscoverSources(input string, password string, logger zerolog.Logger) ([]ArtifactSource, error) {
	info, err := os.Stat(input)
	if err != nil {
		return nil, fmt.Errorf("Input Path Missing: %v", input)
	}
	if !info.IsDir() {
		return discoverCollectionZip(input, password)
	}
	if dirExists(filepath.Join(input, "clients")) {
		return discoverDatastore(input)
	}
	if isCollectionDir(input) {
		return discoverCollection(os.DirFS(input), input, filepath.Base(input))
	}

	// Directory of offline collections - a bad collection is logged and skipped rather than failing the whole run
	entries, err := os.ReadDir(input)
	if err != nil {
		return nil, err
	}
	sources := make([]ArtifactSource, 0)
	for _, entry := range entries {
		p := filepath.Join(input, entry.Name())
		var found []ArtifactSource
		var discoverErr error
		if entry.IsDir() && isCollectionDir(p) {
			found, discoverErr = discoverCollection(os.DirFS(p), p, entry.Name())
		} else if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".zip") {
			found, discoverErr = discoverCollectionZip(p, password)
		} else {
			continue
		}
		if discoverErr != nil {
			logger.Error().Msgf("Skipping Collection %v: %v", p, discoverErr)
			continue
		}
		logger.Info().Msgf("Found Offline Collection: %v (%v result files)", p, len(found))
		sources = append(sources, found...)
	}
	return sources, nil
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func isCollectionDir(dir string) bool {
	return dirExists(filepath.Join(dir, "results"))
}

// discoverDatastore walks clients/<ClientID>/artifacts/<Artifact>/** for JSONL result files.
// Layout: <Artifact>/F.xxx.json (no named sources) or <Artifact>/F.xxx/<Source>.json
func discoverDatastore(root string) ([]ArtifactSource, error) {
	fsys := os.DirFS(root)
	clients, err := fs.ReadDir(fsys, "clients")
	if err != nil {
		return nil, err
	}
	sources := make([]ArtifactSource, 0)
	for _, client := range clients {
		if !client.IsDir() || client.Name() == "server" {
			continue
		}
		artifactsDir := path.Join("clients", client.Name(), "artifacts")
		artifacts, _ := fs.ReadDir(fsys, artifactsDir)
		for _, artifact := range artifacts {
			if !artifact.IsDir() {
				continue
			}
			walkErr := fs.WalkDir(fsys, path.Join(artifactsDir, artifact.Name()), func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() || !strings.HasSuffix(p, ".json") {
					return nil
				}
				source := strings.TrimSuffix(d.Name(), ".json")
				if strings.HasPrefix(d.Name(), "F.") {
					source = ""
				}
				sources = append(sources, ArtifactSource{FS: fsys, Path: p, Root: root, Client: client.Name(), Artifact: artifact.Name(), Source: source})
				return nil
			})
			if walkErr != nil {
				return nil, walkErr
			}
		}
	}
	return sources, nil
}

// discoverCollection reads an offline collection: results/<Artifact>.json or results/<Artifact>%2F<Source>.json,
// with the client identified by the Hostname in client_info.json.
func discoverCollection(fsys fs.FS, root string, fallbackClient string) ([]ArtifactSource, error) {
	client := fallbackClient
	if raw, err := fs.ReadFile(fsys, "client_info.json"); err == nil {
		var info struct{ Hostname string }
		if json.Unmarshal(raw, &info) == nil && info.Hostname != "" {
			client = info.Hostname
		}
	}
	entries, err := fs.ReadDir(fsys, "results")
	if err != nil {
		return nil, fmt.Errorf("No results directory in collection: %w", err)
	}
	sources := make([]ArtifactSource, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		// Collections write a results file for every artifact/source requested, even when it returned no rows
		if info, err := entry.Info(); err == nil && info.Size() == 0 {
			continue
		}
		artifact, source := parseCollectionResultName(entry.Name())
		sources = append(sources, ArtifactSource{FS: fsys, Path: "results/" + entry.Name(), Root: root, Client: client, Artifact: artifact, Source: source})
	}
	return sources, nil
}

// parseCollectionResultName turns "Windows.Forensics.SRUM%2FExecution Stats.json" into ("Windows.Forensics.SRUM", "Execution Stats")
func parseCollectionResultName(name string) (string, string) {
	name = strings.TrimSuffix(name, ".json")
	if decoded, err := url.PathUnescape(name); err == nil {
		name = decoded
	}
	artifact, source, _ := strings.Cut(name, "/")
	return artifact, source
}

func discoverCollectionZip(zipPath string, password string) ([]ArtifactSource, error) {
	fd, err := os.Open(zipPath)
	if err != nil {
		return nil, err
	}
	sources, err := discoverCollectionZipFile(fd, zipPath, password)
	if err != nil {
		fd.Close()
	}
	return sources, err
}

func discoverCollectionZipFile(fd *os.File, zipPath string, password string) ([]ArtifactSource, error) {
	info, err := fd.Stat()
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(fd, info.Size())
	if err != nil {
		return nil, err
	}
	fallbackClient := strings.TrimSuffix(filepath.Base(zipPath), filepath.Ext(zipPath))

	// Encrypted collections are an outer zip holding metadata.json and a WinZip AES encrypted data.zip
	for _, f := range zr.File {
		if f.Name != "data.zip" || f.Flags&0x1 == 0 {
			continue
		}
		if password == "" {
			return nil, errors.New("collection is encrypted - provide the zip password with -password (X509/PGP encrypted collections must have their password recovered via the Velociraptor server first)")
		}
		inner, err := openAESZipMember(f, fd, password)
		if err != nil {
			return nil, err
		}
		return discoverCollection(inner, zipPath, fallbackClient)
	}
	return discoverCollection(zr, zipPath, fallbackClient)
}

// openAESZipMember opens a WinZip AES encrypted, stored (uncompressed) member holding a zip, decrypting in place.
// AES-CTR is seekable, so the inner zip is read with random access straight from the outer file - nothing is extracted.
// ponytail: the trailing HMAC is not verified (that needs a full pass over the data); a wrong password is caught by the
// password verifier and the inner zip's own structure/CRC checks.
func openAESZipMember(f *zip.File, outer io.ReaderAt, password string) (*zip.Reader, error) {
	strength, method, ok := winzipAESExtra(f.Extra)
	if f.Method != 99 || !ok || strength < 1 || strength > 3 {
		return nil, errors.New("data.zip is encrypted with an unsupported scheme (only WinZip AES is supported)")
	}
	if method != zip.Store {
		return nil, fmt.Errorf("data.zip uses unsupported compression method %v inside its encryption", method)
	}
	keyLen := 8 * (int(strength) + 1) // 1=AES-128, 2=AES-192, 3=AES-256
	saltLen := keyLen / 2

	offset, err := f.DataOffset()
	if err != nil {
		return nil, err
	}
	header := make([]byte, saltLen+2)
	if _, err := outer.ReadAt(header, offset); err != nil {
		return nil, err
	}
	keys := pbkdf2SHA1([]byte(password), header[:saltLen], 1000, 2*keyLen+2)
	if !hmac.Equal(keys[2*keyLen:], header[saltLen:]) {
		return nil, errors.New("incorrect collection password")
	}
	block, err := aes.NewCipher(keys[:keyLen])
	if err != nil {
		return nil, err
	}
	size := int64(f.CompressedSize64) - int64(saltLen) - 2 - 10 // salt + verifier ... data ... 10 byte HMAC
	return zip.NewReader(&aesCTRReaderAt{r: outer, base: offset + int64(saltLen) + 2, size: size, block: block}, size)
}

// winzipAESExtra parses the 0x9901 extra field: returns AES strength and the real compression method
func winzipAESExtra(extra []byte) (byte, uint16, bool) {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra)
		size := int(binary.LittleEndian.Uint16(extra[2:]))
		if len(extra) < 4+size {
			break
		}
		if id == 0x9901 && size >= 7 {
			return extra[8], binary.LittleEndian.Uint16(extra[9:]), true
		}
		extra = extra[4+size:]
	}
	return 0, 0, false
}

// aesCTRReaderAt decrypts WinZip AES data on read. WinZip uses a little-endian block counter starting at 1,
// unlike crypto/cipher's big-endian CTR, so the keystream is built per block here.
type aesCTRReaderAt struct {
	r     io.ReaderAt
	base  int64
	size  int64
	block cipher.Block
}

func (a *aesCTRReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= a.size {
		return 0, io.EOF
	}
	atEnd := false
	if remaining := a.size - off; int64(len(p)) > remaining {
		p = p[:remaining]
		atEnd = true
	}
	n, err := a.r.ReadAt(p, a.base+off)
	var counter, keystream [aes.BlockSize]byte
	for i := 0; i < n; {
		pos := off + int64(i)
		binary.LittleEndian.PutUint64(counter[:8], uint64(pos/aes.BlockSize)+1)
		a.block.Encrypt(keystream[:], counter[:])
		for j := int(pos % aes.BlockSize); j < aes.BlockSize && i < n; j, i = j+1, i+1 {
			p[i] ^= keystream[j]
		}
	}
	if err == nil && atEnd {
		err = io.EOF
	}
	return n, err
}

// pbkdf2SHA1 is RFC 8018 PBKDF2 with HMAC-SHA1 (crypto/pbkdf2 only exists from Go 1.24)
func pbkdf2SHA1(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha1.New, password)
	out := make([]byte, 0, keyLen+sha1.Size)
	for block := uint32(1); len(out) < keyLen; block++ {
		prf.Reset()
		prf.Write(salt)
		prf.Write(binary.BigEndian.AppendUint32(nil, block))
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range t {
				t[x] ^= u[x]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}
