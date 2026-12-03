package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// trunkHistory fingerprints exactly the same byte stream in review and archive.
type trunkHistory struct {
	Digest               string
	Files                int
	Bytes                int64
	Calls                []string
	Broadcasts, Roadmaps int
}

func scanTrunkHistory(dst *zip.Writer) (trunkHistory, error) {
	var h trunkHistory
	sum := sha256.New()
	for _, kind := range []string{"calls", "broadcasts", "roadmaps"} {
		base := filepath.Join(Root(), kind)
		if _, err := os.Lstat(base); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return h, err
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == ".tmp" {
				return fs.SkipDir
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(Root(), path)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(rel)
			parts := strings.Split(name, "/")
			if len(parts) == 3 && kind == "calls" && strings.HasPrefix(d.Name(), "agent-") && strings.HasSuffix(d.Name(), ".json") {
				return nil
			}
			if kind == "roadmaps" && len(parts) == 2 && strings.HasSuffix(d.Name(), ".nudged") {
				return nil
			}
			if kind == "broadcasts" && len(parts) == 3 && strings.HasSuffix(parts[1], ".receipts") && strings.HasSuffix(d.Name(), ".json.lock") {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("cannot archive non-regular entry %s", name)
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			digest := sha256.New()
			var w io.Writer = digest
			if dst != nil {
				out, err := dst.Create(name)
				if err != nil {
					return err
				}
				w = io.MultiWriter(w, out)
			}
			n, err := io.Copy(w, f)
			if err != nil {
				return err
			}
			if err = json.NewEncoder(sum).Encode([]string{name, fmt.Sprintf("%x", digest.Sum(nil))}); err != nil {
				return err
			}
			h.Files++
			h.Bytes += n
			switch {
			case kind == "calls" && len(parts) == 3 && d.Name() == "call.json":
				if _, err := f.Seek(0, 0); err != nil {
					return err
				}
				var c Call
				if err := json.NewDecoder(f).Decode(&c); err != nil {
					return err
				}
				if c.ID != parts[1] {
					return fmt.Errorf("call ID mismatch in %s", name)
				}
				h.Calls = append(h.Calls, c.ID+" · "+c.Subject)
			case kind == "broadcasts":
				h.Broadcasts++
			case kind == "roadmaps":
				h.Roadmaps++
			}
			return nil
		})
		if err != nil {
			return h, err
		}
	}
	h.Digest = fmt.Sprintf("%x", sum.Sum(nil))
	return h, nil
}

func trunkArchiveDir() string { return filepath.Join(Root(), "trunk-archives") }
func trunkArchivePath(g uint64, digest string) string {
	return filepath.Join(trunkArchiveDir(), fmt.Sprintf("%06d-%s.zip", g, digest))
}

func stageTrunkArchive(g uint64, want string) error {
	dir := trunkArchiveDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".staging-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	z := zip.NewWriter(f)
	h, err := scanTrunkHistory(z)
	if err != nil {
		return err
	}
	if h.Digest != want {
		return fmt.Errorf("local history changed; review the Line again")
	}
	if err = z.Close(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Read back the CRC-checked contents before publishing the attachment.
	r, err := zip.OpenReader(f.Name())
	if err != nil {
		return err
	}
	sum := sha256.New()
	for _, entry := range r.File {
		src, err := entry.Open()
		if err != nil {
			r.Close()
			return err
		}
		d := sha256.New()
		_, err = io.Copy(d, src)
		src.Close()
		if err != nil {
			r.Close()
			return err
		}
		if err = json.NewEncoder(sum).Encode([]string{entry.Name, fmt.Sprintf("%x", d.Sum(nil))}); err != nil {
			r.Close()
			return err
		}
	}
	if err = r.Close(); err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != want {
		return fmt.Errorf("archive readback digest differs from review")
	}
	if err = os.Rename(f.Name(), trunkArchivePath(g, want)); err != nil {
		return err
	}
	return wizardSyncDir(dir)
}

func readTrunkArchive(path, call string, out io.Writer) error {
	r, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer r.Close()
	fmt.Fprintln(out, "Local archive", path)
	found := false
	for _, e := range r.File {
		if call == "" {
			fmt.Fprintf(out, "%s (%d bytes)\n", e.Name, e.UncompressedSize64)
			continue
		}
		if !strings.HasPrefix(e.Name, "calls/"+call+"/") {
			continue
		}
		found = true
		fmt.Fprintln(out, e.Name)
		rest := strings.TrimPrefix(e.Name, "calls/"+call+"/")
		if rest != "call.json" && !strings.HasPrefix(rest, "turns/") && !strings.HasPrefix(rest, "notes/") {
			continue
		}
		src, err := e.Open()
		if err != nil {
			return err
		}
		_, err = io.Copy(out, src)
		src.Close()
		if err != nil {
			return err
		}
		fmt.Fprintln(out)
	}
	if call != "" && !found {
		return fmt.Errorf("call %q absent from this archive", call)
	}
	return nil
}

// A visible route is the commit record. Before detaching, keep a small
// receipt so old generations stay discoverable after the manifest is removed.
func saveTrunkArchiveReceipt(a LDRAttachment) error {
	return writeState(filepath.Join(trunkArchiveDir(), fmt.Sprintf("%d.json", a.RoutingGeneration)), a.ArchiveDigest)
}

func findTrunkArchive(generation string) (string, error) {
	var want uint64
	var err error
	if generation != "" {
		want, err = strconv.ParseUint(generation, 10, 64)
		if err != nil || want == 0 {
			return "", fmt.Errorf("use a positive routing generation")
		}
	}
	a, ok, err := readLDRAttachment(ldrAttachmentPath(), "")
	if err != nil {
		return "", err
	}
	if ok && a.Version == 2 && (want == 0 || want == a.RoutingGeneration) {
		return trunkArchivePath(a.RoutingGeneration, a.ArchiveDigest), nil
	}
	entries, err := os.ReadDir(trunkArchiveDir())
	if os.IsNotExist(err) {
		return "", fmt.Errorf("no local history archive yet")
	}
	if err != nil {
		return "", err
	}
	var latest uint64
	for _, e := range entries {
		n, ok := strings.CutSuffix(e.Name(), ".json")
		g, err := strconv.ParseUint(n, 10, 64)
		if ok && err == nil && (want == 0 || want == g) && g > latest {
			latest = g
		}
	}
	if latest == 0 {
		return "", fmt.Errorf("no matching committed local history archive")
	}
	var digest string
	if err := readState(filepath.Join(trunkArchiveDir(), fmt.Sprintf("%d.json", latest)), &digest); err != nil {
		return "", err
	}
	if !digestHex(digest) {
		return "", fmt.Errorf("invalid local archive receipt")
	}
	return trunkArchivePath(latest, digest), nil
}
