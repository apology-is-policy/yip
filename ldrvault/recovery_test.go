package ldrvault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
)

var phraseShape = regexp.MustCompile(`^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$`)

func recoveryPaths(t *testing.T) (a, b string) {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "recovery-A.yiprkey"), filepath.Join(dir, "recovery-B.yiprkey")
}

func mustExport(t *testing.T, alg string) (p *RecoveryPair, fileA, fileB []byte, phraseA, phraseB string) {
	t.Helper()
	p, err := NewRecoveryPair(alg)
	if err != nil {
		t.Fatalf("NewRecoveryPair: %v", err)
	}
	t.Cleanup(p.Close)
	pathA, pathB := recoveryPaths(t)
	phraseA, phraseB, err = p.Export(lineA, pathA, pathB)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if fileA, err = os.ReadFile(pathA); err != nil {
		t.Fatal(err)
	}
	if fileB, err = os.ReadFile(pathB); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{pathA, pathB} {
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("%s: mode %v, %v", path, st.Mode().Perm(), err)
			}
		}
	}
	return p, fileA, fileB, phraseA, phraseB
}

func TestRecoveryKeysExportAndOpen(t *testing.T) {
	for _, alg := range []string{ldrcrypto.AlgEd25519, ldrcrypto.AlgECDSAP256} {
		p, fileA, fileB, phraseA, phraseB := mustExport(t, alg)
		pubA, pubB := p.PublicKeys()
		if pubA.Equal(pubB) {
			t.Fatal("the two roots are one key")
		}
		if !phraseShape.MatchString(phraseA) || !phraseShape.MatchString(phraseB) || phraseA == phraseB {
			t.Fatalf("phrases %q %q", phraseA, phraseB)
		}
		if bytes.Equal(fileA, fileB) {
			t.Fatal("the two files are the same")
		}

		body := []byte("creation descriptor")
		for _, c := range []struct {
			file   []byte
			phrase string
			label  string
			pub    ldrcrypto.PublicKey
		}{{fileA, phraseA, RecoveryLabelA, pubA}, {fileB, phraseB, RecoveryLabelB, pubB}} {
			// A phrase typed in lower case with spaces opens the same file.
			typed := strings.ToLower(strings.ReplaceAll(c.phrase, "-", " "))
			r, err := OpenRecoveryKey(c.file, typed)
			if err != nil {
				t.Fatalf("%s root %s: OpenRecoveryKey: %v", alg, c.label, err)
			}
			if !r.PublicKey().Equal(c.pub) || r.Label() != c.label || !bytes.Equal(r.LineID(), lineA) {
				t.Fatalf("%s root %s: opened as %s for line %x", alg, c.label, r.Label(), r.LineID())
			}
			for _, purpose := range rootPurposes {
				sig, err := ldrcrypto.SignDomain(r, purpose, 1, body)
				if err != nil {
					t.Fatalf("root purpose %q: %v", purpose, err)
				}
				if err := ldrcrypto.VerifyDomain(c.pub, purpose, 1, body, sig); err != nil {
					t.Fatalf("root purpose %q: %v", purpose, err)
				}
			}
			for _, purpose := range []string{ldrcrypto.PurposeRegister, ldrcrypto.PurposeJoinReqSig, purposeInvitation, purposeBlueIssue, purposeBlueEvidence, "anything"} {
				if _, err := ldrcrypto.SignDomain(r, purpose, 1, body); !errors.Is(err, ErrScope) {
					t.Fatalf("a root asked for %q: got %v, want ErrScope", purpose, err)
				}
			}
			if _, err := r.SignRaw([]byte("sign this please")); !errors.Is(err, ErrScope) {
				t.Fatalf("a root asked to sign plain bytes: got %v, want ErrScope", err)
			}
			line := r.LineID()
			line[0] ^= 0xff
			if !bytes.Equal(r.LineID(), lineA) {
				t.Fatal("LineID handed out the signer's own slice")
			}
			r.Close()
			r.Close()
			if _, err := ldrcrypto.SignDomain(r, ldrcrypto.PurposeDescriptorSig, 1, body); !errors.Is(err, ErrLocked) {
				t.Fatalf("a closed root: got %v, want ErrLocked", err)
			}
		}

		// The pair itself signs while the line is being created, and stops at
		// Close.
		sa, sb := p.Signers()
		for _, c := range []struct {
			s   ldrcrypto.Signer
			pub ldrcrypto.PublicKey
		}{{sa, pubA}, {sb, pubB}} {
			sig, err := ldrcrypto.SignDomain(c.s, ldrcrypto.PurposeDescriptorSig, 1, body)
			if err != nil {
				t.Fatal(err)
			}
			if err := ldrcrypto.VerifyDomain(c.pub, ldrcrypto.PurposeDescriptorSig, 1, body, sig); err != nil {
				t.Fatal(err)
			}
			if _, err := ldrcrypto.SignDomain(c.s, ldrcrypto.PurposeRegister, 1, body); !errors.Is(err, ErrScope) {
				t.Fatalf("the pair asked for a member purpose: got %v, want ErrScope", err)
			}
		}
		p.Close()
		if _, err := ldrcrypto.SignDomain(sa, ldrcrypto.PurposeDescriptorSig, 1, body); !errors.Is(err, ErrLocked) {
			t.Fatalf("a closed pair: got %v, want ErrLocked", err)
		}
		pa, pb := recoveryPaths(t)
		if _, _, err := p.Export(lineA, pa, pb); !errors.Is(err, ErrLocked) {
			t.Fatalf("Export of a closed pair: got %v, want ErrLocked", err)
		}
	}
}

func TestRecoveryFileOpensOnlyWithItsOwnPhrase(t *testing.T) {
	_, fileA, fileB, phraseA, phraseB := mustExport(t, ldrcrypto.AlgEd25519)

	if _, err := OpenRecoveryKey(fileA, phraseB); !errors.Is(err, sealfile.ErrOpen) {
		t.Fatalf("file A with phrase B: got %v, want ErrOpen", err)
	}
	if _, err := OpenRecoveryKey(fileB, phraseA); !errors.Is(err, sealfile.ErrOpen) {
		t.Fatalf("file B with phrase A: got %v, want ErrOpen", err)
	}
	// Every single mistyped symbol is caught, by the check symbol or by the
	// seal, and never opens the file.
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	caughtByCheck := 0
	for i := 0; i < len(phraseA); i++ {
		if phraseA[i] == '-' {
			continue
		}
		for _, r := range alphabet {
			if byte(r) == phraseA[i] {
				continue
			}
			typed := phraseA[:i] + string(r) + phraseA[i+1:]
			_, err := OpenRecoveryKey(fileA, typed)
			switch {
			case errors.Is(err, sealfile.ErrStringMistyped):
				caughtByCheck++
			case errors.Is(err, sealfile.ErrOpen):
			default:
				t.Fatalf("phrase with symbol %d changed to %c: got %v", i, r, err)
			}
		}
	}
	if caughtByCheck < 600 {
		t.Fatalf("the check symbol caught only %d of 775 single mistypings", caughtByCheck)
	}
	for _, bad := range []string{"", "short", phraseA + "0", phraseA[:len(phraseA)-1], strings.Repeat("U", 25)} {
		if _, err := OpenRecoveryKey(fileA, bad); !errors.Is(err, sealfile.ErrStringFormat) {
			t.Fatalf("phrase %q: got %v, want ErrStringFormat", bad, err)
		}
	}

	// Every changed byte of the file stops the open.
	for i := range fileA {
		changed := bytes.Clone(fileA)
		changed[i] ^= 0x01
		if r, err := OpenRecoveryKey(changed, phraseA); err == nil {
			r.Close()
			t.Fatalf("the file opened with byte %d changed", i)
		}
	}
	for _, n := range []int{0, 1, 12, 13, len(fileA) - 1} {
		if _, err := OpenRecoveryKey(fileA[:n], phraseA); err == nil {
			t.Fatalf("the file opened truncated to %d bytes", n)
		}
	}
	if _, err := OpenRecoveryKey(append(bytes.Clone(fileA), 0), phraseA); err == nil {
		t.Fatal("the file opened with a byte appended")
	}
	big := make([]byte, recoveryKind.MaxFile+1)
	copy(big, fileA)
	if _, err := OpenRecoveryKey(big, phraseA); !errors.Is(err, sealfile.ErrTooLarge) {
		t.Fatalf("an oversize file: got %v, want ErrTooLarge", err)
	}

	// A recovery file is not a vault and a vault is not a recovery file.
	vault := vaultPath(t)
	mustLock(t, mustCreate(t, vault, RoleAdmin))
	raw, err := os.ReadFile(vault)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecoveryKey(raw, phraseA); !errors.Is(err, sealfile.ErrFormat) {
		t.Fatalf("a vault opened as a recovery file: got %v, want ErrFormat", err)
	}
	asVault := vaultPath(t)
	if err := os.WriteFile(asVault, fileA, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(asVault, Expect{Role: RoleAdmin}, testPassword); !errors.Is(err, sealfile.ErrFormat) {
		t.Fatalf("a recovery file opened as a vault: got %v, want ErrFormat", err)
	}
}

func TestRecoveryExportNeverOverwrites(t *testing.T) {
	p, err := NewRecoveryPair("")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	for _, existing := range []string{"A", "B"} {
		pathA, pathB := recoveryPaths(t)
		taken := pathA
		if existing == "B" {
			taken = pathB
		}
		if err := os.WriteFile(taken, []byte("somebody's file"), 0o600); err != nil {
			t.Fatal(err)
		}
		phraseA, phraseB, err := p.Export(lineA, pathA, pathB)
		if !errors.Is(err, ErrExists) || phraseA != "" || phraseB != "" {
			t.Fatalf("path %s taken: got (%q, %q, %v), want ErrExists and no phrase", existing, phraseA, phraseB, err)
		}
		if got, _ := os.ReadFile(taken); string(got) != "somebody's file" {
			t.Fatalf("the existing file was changed: %q", got)
		}
		entries, _ := os.ReadDir(filepath.Dir(pathA))
		if len(entries) != 1 {
			t.Fatalf("a refused export left %d files", len(entries))
		}
	}

	pathA, _ := recoveryPaths(t)
	for _, same := range []string{pathA, filepath.Join(filepath.Dir(pathA), ".", filepath.Base(pathA))} {
		if _, _, err := p.Export(lineA, pathA, same); !errors.Is(err, ErrInvalid) {
			t.Fatalf("one path for both files: got %v, want ErrInvalid", err)
		}
	}
	if _, _, err := p.Export(make([]byte, 15), pathA, pathA+"2"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a short line ID: got %v, want ErrInvalid", err)
	}
	if _, err := os.Lstat(pathA); !os.IsNotExist(err) {
		t.Fatal("a refused export wrote a file")
	}
}

// An export that stops after the first file says so, returns no phrase, and
// leaves the file where it is. It is sealed under a phrase nobody was shown.
func TestRecoveryExportThatStopsHalfway(t *testing.T) {
	p, err := NewRecoveryPair("")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pathA, _ := recoveryPaths(t)
	pathB := filepath.Join(filepath.Dir(pathA), "no-such-folder", "recovery-B.yiprkey")

	phraseA, phraseB, err := p.Export(lineA, pathA, pathB)
	if !errors.Is(err, ErrExportIncomplete) || phraseA != "" || phraseB != "" {
		t.Fatalf("got (%q, %q, %v), want ErrExportIncomplete and no phrase", phraseA, phraseB, err)
	}
	left, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("the first file is gone: %v", err)
	}
	// Trying again does not overwrite what was left.
	_, pathB2 := recoveryPaths(t)
	if _, _, err := p.Export(lineA, pathA, pathB2); !errors.Is(err, ErrExists) {
		t.Fatalf("a second export over the leftover: got %v, want ErrExists", err)
	}
	if now, _ := os.ReadFile(pathA); !bytes.Equal(now, left) {
		t.Fatal("the leftover file was changed")
	}
	// The same pair exports whole to fresh paths.
	freshA, freshB := recoveryPaths(t)
	a, b, err := p.Export(lineA, freshA, freshB)
	if err != nil {
		t.Fatalf("Export to fresh paths: %v", err)
	}
	// The leftover does not open with either phrase that was shown.
	for _, phrase := range []string{a, b} {
		if _, err := OpenRecoveryKey(left, phrase); !errors.Is(err, sealfile.ErrOpen) {
			t.Fatalf("the leftover opened with a phrase of the later export: %v", err)
		}
	}
}

// A file exported for one line does not open as a file for another line: the
// line is in the authenticated header and in the key derivation.
func TestRecoveryFileIsBoundToItsLine(t *testing.T) {
	k, err := newSigKey(ldrcrypto.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	file, phrase, err := sealRecoveryKey(lineA, RecoveryLabelA, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecoveryKey(file, phrase); err != nil {
		t.Fatalf("the file as written: %v", err)
	}
	// The line is in the key derivation as well as in the header. A file whose
	// header honestly names one line, sealed with a key derived for another,
	// does not open.
	otherLine := bytes.Repeat([]byte{0xa2}, len(lineA))
	raw, err := sealfile.ParseString(phrase)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{6}, sealfile.NonceSize)
	hdr, err := ldrcrypto.MarshalCBOR(ldrcrypto.Map{{Key: "label", Value: RecoveryLabelA}, {Key: "line_id", Value: otherLine}, {Key: "nonce", Value: nonce}})
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := sealfile.Prefix(recoveryKind, hdr)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := k.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		salt []byte
		want error
	}{{lineA, sealfile.ErrOpen}, {nil, sealfile.ErrOpen}, {otherLine, nil}} {
		key, err := sealfile.DeriveKey(raw[:], c.salt, labelRecovery, sealfile.KeySize)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := sealfile.Seal(key, nonce, prefix, plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecoveryKey(append(bytes.Clone(prefix), sealed...), phrase); !errors.Is(err, c.want) {
			t.Fatalf("a key derived with line %x under a header for %x: got %v, want %v", c.salt, otherLine, err, c.want)
		}
	}

	// Rewrite the header's line and label in place, keeping every length.
	for _, swap := range [][2][]byte{
		{lineA, bytes.Repeat([]byte{0xa2}, len(lineA))},
		{[]byte("labelaA"), []byte("labelaB")}, // the key "label", then the one-symbol text "A"
	} {
		if bytes.Count(file, swap[0]) != 1 {
			t.Fatalf("expected %x once in the file", swap[0])
		}
		changed := bytes.Replace(file, swap[0], swap[1], 1)
		if _, err := OpenRecoveryKey(changed, phrase); !errors.Is(err, sealfile.ErrOpen) {
			t.Fatalf("a rewritten header: got %v, want ErrOpen", err)
		}
	}
}
