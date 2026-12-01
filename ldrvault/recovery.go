package ldrvault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/apology-is-policy/yip/internal/sealfile"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrstore"
)

// Recovery key files hold a line's two root keys. They are not part of a vault
// and never under the master password: each is sealed with its own phrase,
// which the board generates and the person keeps apart from the file.

const (
	labelRecovery = "yip.recovery.v1"

	// RecoveryLabelA and RecoveryLabelB name the two root keys of a line.
	RecoveryLabelA = "A"
	RecoveryLabelB = "B"
)

var recoveryKind = sealfile.Kind{
	Magic:   [8]byte{'Y', 'I', 'P', 'R', 'K', 'E', 'Y', 0},
	Version: 1,
	MaxFile: 64 << 10,
}

var recoveryLimits = ldrcrypto.Limits{MaxBytes: sealfile.MaxHeader, MaxDepth: 4, MaxItems: 16}

// ErrExportIncomplete reports an export that stopped after writing a file.
// What was written stays, sealed under a phrase nobody was shown, and is never
// overwritten. It can be deleted.
var ErrExportIncomplete = errors.New("ldrvault: recovery export did not complete")

// RecoveryPair is the two root keys of a line while it is being created. They
// exist in memory only.
type RecoveryPair struct {
	mu     sync.Mutex
	a, b   *sigKey
	closed bool
}

// NewRecoveryPair makes two root keys.
func NewRecoveryPair(alg string) (*RecoveryPair, error) {
	a, err := newSigKey(alg)
	if err != nil {
		return nil, err
	}
	b, err := newSigKey(alg)
	if err != nil {
		a.wipe()
		return nil, err
	}
	return &RecoveryPair{a: a, b: b}, nil
}

// PublicKeys returns the two root public keys.
func (p *RecoveryPair) PublicKeys() (a, b ldrcrypto.PublicKey) {
	return p.a.pub.Clone(), p.b.pub.Clone()
}

func (p *RecoveryPair) signer(k *sigKey) ldrcrypto.Signer {
	return &purposeSigner{
		pub:     k.pub.Clone(),
		allowed: rootPurposes,
		enter: func() error {
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return ErrLocked
			}
			return nil // held until leave, so Close waits for a running signature
		},
		leave: p.mu.Unlock,
		find:  func() (*sigKey, error) { return k, nil },
	}
}

// Signers returns signers for the two roots. They sign what creating,
// initializing and recovering a line needs, and refuse once the pair is
// closed.
func (p *RecoveryPair) Signers() (a, b ldrcrypto.Signer) {
	return p.signer(p.a), p.signer(p.b)
}

// Close overwrites both keys.
func (p *RecoveryPair) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	p.a.wipe()
	p.b.wipe()
}

func sealRecoveryKey(lineID []byte, label string, k *sigKey) (file []byte, phrase string, err error) {
	if err := validLine(lineID); err != nil {
		return nil, "", err
	}
	phrase, raw, err := sealfile.NewString()
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(raw[:])
	nonce, err := sealfile.NewNonce()
	if err != nil {
		return nil, "", err
	}
	hdr, err := ldrcrypto.MarshalCBORWithLimits(ldrcrypto.Map{
		{Key: "label", Value: label},
		{Key: "line_id", Value: lineID},
		{Key: "nonce", Value: nonce},
	}, recoveryLimits)
	if err != nil {
		return nil, "", err
	}
	prefix, err := sealfile.Prefix(recoveryKind, hdr)
	if err != nil {
		return nil, "", err
	}
	key, err := sealfile.DeriveKey(raw[:], lineID, labelRecovery, sealfile.KeySize)
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(key)
	plain, err := k.encode()
	if err != nil {
		return nil, "", err
	}
	defer sealfile.Wipe(plain)
	sealed, err := sealfile.Seal(key, nonce, prefix, plain)
	if err != nil {
		return nil, "", err
	}
	return append(prefix, sealed...), phrase, nil
}

// RecoverySigner is a root key opened from a recovery file. It is in memory
// only.
type RecoverySigner interface {
	ldrcrypto.Signer
	LineID() []byte
	Label() string
	Close()
}

type recoverySigner struct {
	*purposeSigner
	mu     sync.Mutex
	k      *sigKey
	closed bool
	line   []byte
	label  string
}

func (r *recoverySigner) LineID() []byte { return bytes.Clone(r.line) }
func (r *recoverySigner) Label() string  { return r.label }
func (r *recoverySigner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.k.wipe()
	}
}

// OpenRecoveryKey opens a recovery file with its phrase.
func OpenRecoveryKey(file []byte, phrase string) (RecoverySigner, error) {
	raw, err := sealfile.ParseString(phrase)
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(raw[:])
	hdrBytes, sealed, aad, err := sealfile.Split(recoveryKind, file)
	if err != nil {
		return nil, err
	}
	dec, err := ldrcrypto.UnmarshalCBOR(hdrBytes, recoveryLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: header is not a map", sealfile.ErrFormat)
	}
	if err := ldrcrypto.RequireExactKeys(m, []string{"label", "line_id", "nonce"}); err != nil {
		return nil, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	label, e1 := ldrcrypto.MapString(m, "label")
	lineID, e2 := ldrcrypto.MapBytes(m, "line_id")
	nonce, e3 := ldrcrypto.MapBytesLen(m, "nonce", sealfile.NonceSize)
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, fmt.Errorf("%w: header: %v", sealfile.ErrFormat, err)
	}
	if (label != RecoveryLabelA && label != RecoveryLabelB) || validLine(lineID) != nil {
		return nil, fmt.Errorf("%w: header", sealfile.ErrFormat)
	}
	key, err := sealfile.DeriveKey(raw[:], lineID, labelRecovery, sealfile.KeySize)
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(key)
	plain, err := sealfile.Open(key, nonce, aad, sealed)
	if err != nil {
		return nil, err
	}
	defer sealfile.Wipe(plain)
	k, err := decodeSigKey(plain)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", sealfile.ErrFormat, err)
	}
	r := &recoverySigner{k: k, line: bytes.Clone(lineID), label: label}
	r.purposeSigner = &purposeSigner{
		pub:     k.pub.Clone(),
		allowed: rootPurposes,
		enter: func() error {
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				return ErrLocked
			}
			return nil
		},
		leave: r.mu.Unlock,
		find:  func() (*sigKey, error) { return r.k, nil },
	}
	return r, nil
}

func writeCreateOnly(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := ldrstore.SyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return ldrstore.SyncDir(filepath.Dir(path))
}

// verifyExport reads a recovery file back from disk and checks that it opens
// with its phrase and holds the right key for the right line.
func verifyExport(path, phrase string, lineID []byte, label string, want ldrcrypto.PublicKey) error {
	raw, err := sealfile.ReadFile(recoveryKind, path)
	if err != nil {
		return err
	}
	r, err := OpenRecoveryKey(raw, phrase)
	if err != nil {
		return err
	}
	defer r.Close()
	if !r.PublicKey().Equal(want) || r.Label() != label || !bytes.Equal(r.LineID(), lineID) {
		return errors.New("the file read back does not hold the key that was written")
	}
	return nil
}

// Export writes the two roots to two files, each sealed with its own fresh
// phrase. Each file is written create-only, and Export refuses if either path
// exists. It then reads both files back from disk, opens each with its phrase
// and checks that what came out is the right key. It returns the phrases only
// if all of that succeeded.
//
// Nothing about the new line should leave the board's memory until Export has
// returned and the person has confirmed the save.
func (p *RecoveryPair) Export(lineID []byte, pathA, pathB string) (phraseA, phraseB string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return "", "", ErrLocked
	}
	if err := validLine(lineID); err != nil {
		return "", "", err
	}
	if filepath.Clean(pathA) == filepath.Clean(pathB) {
		return "", "", fmt.Errorf("%w: the two recovery files need different paths", ErrInvalid)
	}
	for _, path := range []string{pathA, pathB} {
		if _, err := os.Lstat(path); err == nil {
			return "", "", fmt.Errorf("%w: %s", ErrExists, path)
		} else if !os.IsNotExist(err) {
			return "", "", err
		}
	}
	fileA, phraseA, err := sealRecoveryKey(lineID, RecoveryLabelA, p.a)
	if err != nil {
		return "", "", err
	}
	fileB, phraseB, err := sealRecoveryKey(lineID, RecoveryLabelB, p.b)
	if err != nil {
		return "", "", err
	}
	if err := writeCreateOnly(pathA, fileA); err != nil {
		if os.IsExist(err) {
			return "", "", fmt.Errorf("%w: %s", ErrExists, pathA)
		}
		return "", "", err
	}
	// From here a file exists. A failure leaves it in place and says so.
	if err := writeCreateOnly(pathB, fileB); err != nil {
		return "", "", fmt.Errorf("%w: %s was written, %s was not: %v", ErrExportIncomplete, pathA, pathB, err)
	}
	if err := verifyExport(pathA, phraseA, lineID, RecoveryLabelA, p.a.pub); err != nil {
		return "", "", fmt.Errorf("%w: %s: %v", ErrExportIncomplete, pathA, err)
	}
	if err := verifyExport(pathB, phraseB, lineID, RecoveryLabelB, p.b.pub); err != nil {
		return "", "", fmt.Errorf("%w: %s: %v", ErrExportIncomplete, pathB, err)
	}
	return phraseA, phraseB, nil
}
