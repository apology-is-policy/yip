package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apology-is-policy/yip/ldrclient"
	"github.com/apology-is-policy/yip/ldrcore"
	"github.com/apology-is-policy/yip/ldrcrypto"
	"github.com/apology-is-policy/yip/ldrrelay"
)

const ldrUsage = `yip ldr -- Long Distance Relay client, equal-roots admin, and P3 enrollment ceremony.

  yip ldr wizard help    Guided relay setup and workstation enrollment

  yip ldr handover --dir <credential> --in <line.handover.cbor> --expect <trusted-bundle-sha256>
  yip ldr inspect --descriptor <file> [--expect <trusted-digest> --probe]

  ROOT & LINE BOOTSTRAP (equal 1-of-2 roots, Ed25519 or ECDSA P-256)
    yip ldr root keygen --out <keyfile> [--pub <pubfile>] [--alg ed25519|ecdsa-p256-sha256]
    yip ldr root descriptor --line-id <hex|auto> --root1 <file> --root2 <file> \
        --url <https://...> [--session-binding <tls13_exporter|ws_tls13_exporter>] \
        --tls-policy <pin_spki_sha256|pin_ca_root_pem|webpki> [--tls-pin <hex-or-pem-file>] \
        [--outer-tls-policy <webpki|pin_ca_root_pem|pin_spki_sha256>] [--outer-tls-pin <hex-or-pem-file>] \
        [--inner-server-name <host>] --signer <root-keyfile> --out <desc.cbor>
    yip ldr root init-line --dir <client-dir> --descriptor <desc.cbor> --root-key <file>
    yip ldr root authorize-operator --dir <client-dir> --root-key <file> --operator-pub <file>
    yip ldr root revoke-operator --dir <client-dir> --root-key <file> --operator-pub <file>
    yip ldr root replace-root --dir <client-dir> --root-key <file> --old-root-pub <file> --new-root-pub <file>
    yip ldr root reader-request --dir <admin-dir> --namespace <ns> [--alg ed25519|ecdsa-p256-sha256] --out <req.cbor>

  P3 KEY-FIRST ENROLLMENT, REVOCATION & O25 FULL-REPLAY ONBOARDING
    yip ldr join inspect --request <req.cbor>
    yip ldr join request --dir <client-dir> --descriptor <desc.cbor> [--expect <descriptor-digest>] --namespace <ns> [--actor-limit 4] [--reader] --out <req.cbor>
    yip ldr join challenge --operator-key <file> --request <req.cbor> [--expect-request <reviewed-digest>]
        [--expect-signing <fingerprint>] [--expect-encryption <fingerprint>] --out-challenge <ch.cbor> --out-secret <sec.cbor>
    yip ldr join prove --dir <client-dir> --operator-pub <file> --request <req.cbor> --challenge <ch.cbor> --out <proof.cbor>
    yip ldr join enroll --dir <client-dir> --operator-key <file> --request <req.cbor> --challenge <ch.cbor> --secret <sec.cbor> --proof <proof.cbor>
    yip ldr join revoke --dir <admin-dir> --operator-key <file> --cred-id <hex>
    yip ldr join activate --dir <client-dir>

  EPOCHS, SYNC, ACTORS, CALLS, BROADCASTS, REGISTERS & STATUS (host-local resources stay local)
    yip ldr epoch activate --dir <client-dir> --operator-key <file>
    yip ldr sync --dir <client-dir> [--role credential|operator|root] [--key <file>] [--project] [--scan]
    yip ldr actor declare|remove|addressing|list --dir <client-dir> ...
    yip ldr call open|say|bye|note|read|status|attach|ratify|dispute|measure|resolve|list --dir <client-dir> ...
    yip ldr broadcast create|list|read|reply --dir <client-dir> ...
    yip ldr register put|list --dir <client-dir> ...
    yip ldr attach --dir <client-dir> [--line <line>] [--as <local-agent>] [--actor <ldr-actor>]
    yip ldr detach [--line <line>]
    yip ldr status --dir <client-dir>
`

// LDRCLI dispatches `yip ldr <group> <subcommand> ...`.
func LDRCLI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = io.WriteString(out, ldrUsage)
		return nil
	}
	group, rest := args[0], args[1:]
	switch group {
	case "handover":
		return applyHandoverCLI(rest, out)
	case "team-board":
		if len(rest) != 0 {
			return errors.New("team-board takes input from Switchboard")
		}
		return runTeamBoard(os.Stdin, out)
	case "wizard":
		return wizardCLI(rest, out)
	case "inspect":
		rest, path := takeFlag(rest, "--descriptor", "")
		rest, expected := takeFlag(rest, "--expect", "")
		probe := hasFlag(rest, "--probe")
		if path == "" || (probe && expected == "") {
			return errors.New("inspect requires --descriptor; --probe also requires --expect from a trusted channel")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		d, hash, _, _, err := ldrcrypto.VerifyLineBootstrap(raw)
		if err != nil {
			return err
		}
		digest := hex.EncodeToString(hash[:])
		fmt.Fprintf(out, "Line %x\nDescriptor %s\nRelay %s\nCarrier %s\nOrigin TLS %s\n", d.LineID, digest, d.RelayOrigin.URL, d.RelayOrigin.SessionBinding, d.RelayOrigin.TLSPolicy)
		if d.Handover != nil {
			digest = fmt.Sprintf("%x", sha256.Sum256(raw))
			fmt.Fprintf(out, "Handover SHA-256 %s · checkpoint %d\n", digest, d.Handover.Seq)
		}
		if expected != "" && !strings.EqualFold(expected, digest) {
			return errors.New("trusted descriptor fingerprint differs")
		}
		if probe {
			ctx, cancel := ldrTimeoutCtx()
			defer cancel()
			if err := ldrrelay.ProbeOrigin(ctx, d.RelayOrigin); err != nil {
				return err
			}
			fmt.Fprintln(out, "Origin verified over TLS 1.3")
		}
		return nil
	case "root":
		return ldrRootCLI(rest, out)
	case "join":
		return ldrJoinCLI(rest, out)
	case "epoch":
		return ldrEpochCLI(rest, out)
	case "sync":
		return ldrSyncCLI(rest, out)
	case "actor":
		return ldrActorCLI(rest, out)
	case "call":
		return ldrCallCLI(rest, out)
	case "broadcast":
		return ldrBroadcastCLI(rest, out)
	case "register":
		return ldrRegisterCLI(rest, out)
	case "attach":
		return ldrAttachCLI(rest, out)
	case "detach":
		return ldrDetachCLI(rest, out)
	case "status":
		return ldrStatusCLI(rest, out)
	default:
		return fmt.Errorf("unknown ldr command %q\n\n%s", group, ldrUsage)
	}
}

func ldrTimeoutCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// The workstation PBX briefly locks its replica on each Trunk update.
func openLDRCommandClient(dir string) (*ldrclient.Client, error) {
	ctx, cancel := ldrTimeoutCtx()
	defer cancel()
	return ldrclient.OpenClientWait(ctx, dir)
}

func ldrRootCLI(args []string, out io.Writer) error {
	return ldrRootAction(args, out, "authorize_operator")
}

func ldrRootAction(args []string, out io.Writer, action string) error {
	if len(args) == 0 {
		return errors.New("usage: yip ldr root <keygen|descriptor|init-line|authorize-operator|replace-root|reader-request>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "keygen":
		var outPath, pubPath, alg string
		rest, outPath = takeFlag(rest, "--out", "")
		rest, pubPath = takeFlag(rest, "--pub", "")
		rest, alg = takeFlag(rest, "--alg", "")
		if outPath == "" {
			return errors.New("root keygen requires --out <keyfile>")
		}
		if pubPath != "" {
			alias, err := ldrclient.PathsAlias(outPath, pubPath)
			if err != nil {
				return err
			}
			if alias {
				return fmt.Errorf("%w: root keygen --out and --pub refer to the same destination %s", ldrclient.ErrOutputCollision, outPath)
			}
		}

		// Inspect destination state before generating or writing either artifact:
		//  - Rerunning over an existing key without a pending missing --pub refuses.
		//  - If --out already holds a valid regular signing key and --pub does not
		//    yet exist (retry after a failed second-output write), resume without
		//    replacing the existing private key.
		outInfo, outStatErr := os.Lstat(outPath)
		if outStatErr == nil {
			if pubPath == "" {
				return fmt.Errorf("%w: %s", ldrclient.ErrOutputExists, outPath)
			}
			if _, pubStatErr := os.Lstat(pubPath); pubStatErr == nil {
				return fmt.Errorf("%w: %s and %s already exist", ldrclient.ErrOutputExists, outPath, pubPath)
			} else if !os.IsNotExist(pubStatErr) {
				return pubStatErr
			}
			if !outInfo.Mode().IsRegular() {
				return fmt.Errorf("%w: %s is not a regular signing key file", ldrclient.ErrOutputExists, outPath)
			}
			km, err := ldrclient.LoadSigningKey(outPath)
			if err != nil {
				return fmt.Errorf("%w: existing %s is not a valid signing key: %v", ldrclient.ErrOutputExists, outPath, err)
			}
			if alg != "" && km.Alg != alg {
				return fmt.Errorf("%w: existing signing key %s uses alg %s, not %s", ldrclient.ErrOutputExists, outPath, km.Alg, alg)
			}
			if err := ldrclient.SavePublicKey(pubPath, km.Signer.PublicKey()); err != nil {
				return err
			}
			fp, err := ldrclient.KeyFingerprint(km.Signer.PublicKey())
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"key":         outPath,
				"pub":         pubPath,
				"alg":         km.Alg,
				"fingerprint": fp,
				"resumed":     true,
			})
		} else if !os.IsNotExist(outStatErr) {
			return outStatErr
		}
		if pubPath != "" {
			if _, pubStatErr := os.Lstat(pubPath); pubStatErr == nil {
				return fmt.Errorf("%w: %s", ldrclient.ErrOutputExists, pubPath)
			} else if !os.IsNotExist(pubStatErr) {
				return pubStatErr
			}
		}

		km, err := ldrclient.GenerateSigningKey(alg)
		if err != nil {
			return err
		}
		if err := ldrclient.SaveSigningKey(outPath, km); err != nil {
			return err
		}
		if pubPath != "" {
			if err := ldrclient.SavePublicKey(pubPath, km.Signer.PublicKey()); err != nil {
				return err
			}
		}
		fp, err := ldrclient.KeyFingerprint(km.Signer.PublicKey())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"key":         outPath,
			"pub":         pubPath,
			"alg":         km.Alg,
			"fingerprint": fp,
			"resumed":     false,
		})

	case "descriptor":
		var lineHex, r1Path, r2Path, rawURL, tlsPol, tlsPinArg, sessionBinding, outerPol, outerPinArg, innerSN, signerPath, outPath string
		rest, lineHex = takeFlag(rest, "--line-id", "auto")
		rest, r1Path = takeFlag(rest, "--root1", "")
		rest, r2Path = takeFlag(rest, "--root2", "")
		rest, rawURL = takeFlag(rest, "--url", "")
		rest, tlsPol = takeFlag(rest, "--tls-policy", ldrcrypto.TLSPolicyPinSPKISHA256)
		rest, tlsPinArg = takeFlag(rest, "--tls-pin", "")
		rest, sessionBinding = takeFlag(rest, "--session-binding", ldrcrypto.SessionBindingTLS13Exporter)
		rest, outerPol = takeFlag(rest, "--outer-tls-policy", "")
		rest, outerPinArg = takeFlag(rest, "--outer-tls-pin", "")
		rest, innerSN = takeFlag(rest, "--inner-server-name", "")
		rest, signerPath = takeFlag(rest, "--signer", "")
		rest, outPath = takeFlag(rest, "--out", "")
		if r1Path == "" || r2Path == "" || rawURL == "" || signerPath == "" || outPath == "" {
			return errors.New("root descriptor requires --root1, --root2, --url, --signer, --out")
		}
		if sessionBinding != ldrcrypto.SessionBindingWSTLS13Exporter && outerPinArg != "" {
			return errors.New("--outer-tls-pin requires ws_tls13_exporter")
		}
		if sessionBinding == ldrcrypto.SessionBindingWSTLS13Exporter && outerPol == "" {
			outerPol = ldrcrypto.TLSPolicyWebPKI
		}
		for _, inPath := range []string{r1Path, r2Path, signerPath} {
			if alias, err := ldrclient.PathsAlias(outPath, inPath); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: root descriptor --out aliases input %s", ldrclient.ErrOutputCollision, inPath)
			}
		}
		if tlsPol == ldrcrypto.TLSPolicyPinCARootPEM && tlsPinArg != "" {
			if alias, err := ldrclient.PathsAlias(outPath, tlsPinArg); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: root descriptor --out aliases --tls-pin input %s", ldrclient.ErrOutputCollision, tlsPinArg)
			}
		}
		if outerPol == ldrcrypto.TLSPolicyPinCARootPEM && outerPinArg != "" {
			if alias, err := ldrclient.PathsAlias(outPath, outerPinArg); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: root descriptor --out aliases --outer-tls-pin input %s", ldrclient.ErrOutputCollision, outerPinArg)
			}
		}
		if _, err := os.Lstat(outPath); err == nil {
			return fmt.Errorf("%w: %s", ldrclient.ErrOutputExists, outPath)
		} else if !os.IsNotExist(err) {
			return err
		}
		var lineID []byte
		if lineHex == "auto" {
			lineID = make([]byte, 16)
			if _, err := io.ReadFull(rand.Reader, lineID); err != nil {
				return err
			}
		} else {
			var err error
			lineID, err = hex.DecodeString(lineHex)
			if err != nil {
				return err
			}
		}
		pk1, err := ldrclient.LoadPublicKey(r1Path)
		if err != nil {
			return err
		}
		pk2, err := ldrclient.LoadPublicKey(r2Path)
		if err != nil {
			return err
		}
		signerKM, err := ldrclient.LoadSigningKey(signerPath)
		if err != nil {
			return err
		}
		parsePin := func(pol, arg, flagName string) ([]byte, error) {
			switch pol {
			case ldrcrypto.TLSPolicyPinSPKISHA256:
				b, err := hex.DecodeString(strings.TrimSpace(arg))
				if err != nil {
					return nil, fmt.Errorf("invalid hex %s: %w", flagName, err)
				}
				return b, nil
			case ldrcrypto.TLSPolicyPinCARootPEM:
				return os.ReadFile(arg)
			case ldrcrypto.TLSPolicyWebPKI:
				if arg != "" {
					return nil, fmt.Errorf("%s is incompatible with webpki", flagName)
				}
				return nil, nil
			default:
				return nil, fmt.Errorf("unsupported policy %q", pol)
			}
		}
		tlsPin, err := parsePin(tlsPol, tlsPinArg, "--tls-pin")
		if err != nil {
			return err
		}
		var outerPin []byte
		if sessionBinding == ldrcrypto.SessionBindingWSTLS13Exporter {
			outerPin, err = parsePin(outerPol, outerPinArg, "--outer-tls-pin")
			if err != nil {
				return err
			}
		}
		desc := ldrcrypto.CreationDescriptor{
			Version:    1,
			LineID:     lineID,
			Generation: 1,
			RootKeys:   []ldrcrypto.PublicKey{pk1, pk2},
			RelayOrigin: ldrcrypto.RelayOrigin{
				URL:             rawURL,
				TLSPolicy:       tlsPol,
				TLSPin:          tlsPin,
				SessionBinding:  sessionBinding,
				OuterTLSPolicy:  outerPol,
				OuterTLSPin:     outerPin,
				InnerServerName: innerSN,
			},
			Profile: ldrcrypto.ProfileV1(),
		}
		signed, err := ldrcrypto.SignCreationDescriptor(signerKM.Signer, desc)
		if err != nil {
			return err
		}
		raw, err := signed.MarshalCanonical()
		if err != nil {
			return err
		}
		_, cd, genesis, _, err := ldrcrypto.VerifyCreationDescriptor(raw)
		if err != nil {
			return err
		}
		if err := ldrclient.SaveCreationDescriptor(outPath, raw); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"descriptor":        outPath,
			"line_id":           hex.EncodeToString(lineID),
			"descriptor_digest": hex.EncodeToString(cd[:]),
			"genesis_anchor":    hex.EncodeToString(genesis[:]),
		})

	case "init-line":
		var dir, descPath, rootKeyPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, descPath = takeFlag(rest, "--descriptor", "")
		rest, rootKeyPath = takeFlag(rest, "--root-key", "")
		if dir == "" || descPath == "" || rootKeyPath == "" {
			return errors.New("root init-line requires --dir, --descriptor, --root-key")
		}
		rawDesc, err := os.ReadFile(descPath)
		if err != nil {
			return err
		}
		rootKM, err := ldrclient.LoadSigningKey(rootKeyPath)
		if err != nil {
			return err
		}
		cl, err := ldrclient.InitClientDir(ldrclient.InitDirOptions{
			Dir: dir, DirKind: ldrclient.DirKindAdmin, SignedDescriptor: rawDesc, Activated: true,
		})
		if err != nil {
			return err
		}
		defer cl.Close()
		return ldrInitializeClient(cl, rootKM, out, "line_init")

	case "authorize-operator":
		var dir, rootKeyPath, opPubPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, rootKeyPath = takeFlag(rest, "--root-key", "")
		rest, opPubPath = takeFlag(rest, "--operator-pub", "")
		if dir == "" || rootKeyPath == "" || opPubPath == "" {
			return errors.New("root authorize-operator requires --dir, --root-key, --operator-pub")
		}
		rootKM, err := ldrclient.LoadSigningKey(rootKeyPath)
		if err != nil {
			return err
		}
		opPub, err := ldrclient.LoadPublicKey(opPubPath)
		if err != nil {
			return err
		}
		opCBOR, err := opPub.ToCBOR()
		if err != nil {
			return err
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		cl.AttachRootKey(rootKM)

		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
		if err != nil {
			return err
		}
		defer sess.Close()
		if _, err := cl.Anchor(ctx, sess); err != nil {
			return err
		}
		st := cl.State()
		opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
			Action: action, Origin: ldrcore.OriginRoot, OpType: "operator_key_authorize",
			Expect: ldrcrypto.ExpectMap{"root_rev": uint64(st.Line.RootRev)},
			Fields: ldrcrypto.Map{{Key: "operator_key", Value: opCBOR}},
		})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, sess, opID)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("operator_key_authorize did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
		}
		_, _ = cl.Sync(ctx, sess)
		return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq})

	case "revoke-operator":
		return ldrRootRevokeOperatorCLI(rest, out)

	case "replace-root":
		var dir, rootKeyPath, oldPath, newPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, rootKeyPath = takeFlag(rest, "--root-key", "")
		rest, oldPath = takeFlag(rest, "--old-root-pub", "")
		rest, newPath = takeFlag(rest, "--new-root-pub", "")
		if dir == "" || rootKeyPath == "" || oldPath == "" || newPath == "" {
			return errors.New("root replace-root requires --dir, --root-key, --old-root-pub, --new-root-pub")
		}
		rootKM, err := ldrclient.LoadSigningKey(rootKeyPath)
		if err != nil {
			return err
		}
		oldPK, err := ldrclient.LoadPublicKey(oldPath)
		if err != nil {
			return err
		}
		newPK, err := ldrclient.LoadPublicKey(newPath)
		if err != nil {
			return err
		}
		oldC, err := oldPK.ToCBOR()
		if err != nil {
			return err
		}
		newC, err := newPK.ToCBOR()
		if err != nil {
			return err
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		cl.AttachRootKey(rootKM)

		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
		if err != nil {
			return err
		}
		defer sess.Close()
		if _, err := cl.Anchor(ctx, sess); err != nil {
			return err
		}
		st := cl.State()
		opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
			Action: "replace_root", Origin: ldrcore.OriginRoot, OpType: "root_member_replace",
			Expect: ldrcrypto.ExpectMap{"root_rev": uint64(st.Line.RootRev)},
			Fields: ldrcrypto.Map{{Key: "new_root_key", Value: newC}, {Key: "old_root_key", Value: oldC}},
		})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, sess, opID)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("root_member_replace did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
		}
		_, _ = cl.Sync(ctx, sess)
		return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq})

	case "reader-request":
		var dir, ns, alg, outPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, ns = takeFlag(rest, "--namespace", "")
		rest, alg = takeFlag(rest, "--alg", "")
		rest, outPath = takeFlag(rest, "--out", "")
		if dir == "" || ns == "" || outPath == "" {
			return errors.New("root reader-request requires --dir, --namespace, --out")
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		req, resumed, err := cl.EnsureAdminReaderRequest(ns, alg)
		if err != nil {
			return err
		}
		if err := ldrclient.SaveJoinRequest(outPath, req); err != nil {
			return err
		}
		sigFP, err := ldrclient.KeyFingerprint(req.SigningKey)
		if err != nil {
			return err
		}
		encFP, err := ldrclient.KeyFingerprint(req.EncryptionKey)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"sig_fingerprint": sigFP, "enc_fingerprint": encFP,
			"request":    outPath,
			"cred_id":    hex.EncodeToString(req.CredID[:]),
			"request_id": hex.EncodeToString(req.RequestID),
			"namespace":  ns,
			"reader":     true,
			"resumed":    resumed,
		})

	default:
		return fmt.Errorf("unknown root subcommand %q", sub)
	}
}

func ldrInitializeClient(cl *ldrclient.Client, rootKM *ldrclient.SigningKeyMaterial, out io.Writer, action string) error {
	cl.AttachRootKey(rootKM)

	ctx, cancel := ldrTimeoutCtx()
	defer cancel()
	sess, err := cl.Dial(ctx, ldrcrypto.PrincipalRoot)
	if err != nil {
		return err
	}
	defer sess.Close()
	desc, cd, _, _ := cl.Descriptor()
	rk0, _ := desc.RootKeys[0].ToCBOR()
	rk1, _ := desc.RootKeys[1].ToCBOR()
	profMap, _ := desc.Profile.ToCBORMap()
	opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
		Action: action, Origin: ldrcore.OriginRoot, OpType: "line_init",
		Fields: ldrcrypto.Map{
			{Key: "descriptor_digest", Value: cd[:]},
			{Key: "profile", Value: profMap},
			{Key: "root_keys", Value: []any{rk0, rk1}},
		},
	})
	if err != nil {
		return err
	}
	rep, err := cl.Send(ctx, sess, opID)
	if err != nil {
		return err
	}
	if rep.Outcome.Kind != ldrcore.Committed {
		return fmt.Errorf("line_init did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
	}
	if _, err := cl.Sync(ctx, sess); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"op_id": opID, "seq": rep.Outcome.Seq, "head": hex.EncodeToString(rep.Head[:]),
	})
}

func ldrJoinCLI(args []string, out io.Writer) error {
	return ldrJoinAction(args, out, "credential_enroll")
}

func ldrJoinAction(args []string, out io.Writer, action string) error {
	if len(args) == 0 {
		return errors.New("usage: yip ldr join <inspect|request|challenge|prove|enroll|activate|revoke>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "inspect":
		rest, path := takeFlag(rest, "--request", "")
		if path == "" || len(rest) != 0 {
			return errors.New("usage: yip ldr join inspect --request <file>")
		}
		req, digest, err := ldrclient.LoadJoinRequest(path)
		if err != nil {
			return err
		}
		signing, err := ldrclient.KeyFingerprint(req.SigningKey)
		if err != nil {
			return err
		}
		encryption, err := ldrclient.KeyFingerprint(req.EncryptionKey)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"request_digest": hex.EncodeToString(digest[:]), "request_id": hex.EncodeToString(req.RequestID),
			"line_id": hex.EncodeToString(req.LineID), "generation": req.Generation,
			"descriptor_digest": hex.EncodeToString(req.DescriptorDigest[:]), "cred_id": hex.EncodeToString(req.CredID[:]),
			"sig_fingerprint": signing, "enc_fingerprint": encryption,
			"namespace": req.Grant.NamespaceID, "actor_limit": req.Grant.ActorLimit,
			"reader": req.Grant.Reader, "capabilities": append([]string{}, req.Grant.Capabilities...),
		})

	case "request":
		var dir, descPath, ns, limitStr, alg, outPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, descPath = takeFlag(rest, "--descriptor", "")
		rest, ns = takeFlag(rest, "--namespace", "")
		rest, expectedDescriptor := takeFlag(rest, "--expect", "")
		rest, limitStr = takeFlag(rest, "--actor-limit", "4")
		rest, alg = takeFlag(rest, "--alg", ldrcrypto.AlgEd25519)
		rest, outPath = takeFlag(rest, "--out", "")
		reader := hasFlag(rest, "--reader")
		if dir == "" || descPath == "" || ns == "" || outPath == "" {
			return errors.New("join request requires --dir, --descriptor, --namespace, --out")
		}
		if alias, err := ldrclient.PathsAlias(outPath, descPath); err != nil {
			return err
		} else if alias {
			return fmt.Errorf("%w: join request --out aliases --descriptor %s", ldrclient.ErrOutputCollision, descPath)
		}
		for _, reserved := range []string{"cred.key", "config.cbor", "verified.wal", "outbox.cbor", "epochs.cbor", "cursors.cbor"} {
			if alias, err := ldrclient.PathsAlias(outPath, filepath.Join(dir, reserved)); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: join request --out collides with reserved client file %s", ldrclient.ErrOutputCollision, reserved)
			}
		}
		if _, err := os.Lstat(outPath); err == nil {
			return fmt.Errorf("%w: %s", ldrclient.ErrOutputExists, outPath)
		} else if !os.IsNotExist(err) {
			return err
		}
		limit, err := strconv.ParseUint(limitStr, 10, 64)
		if err != nil {
			return err
		}
		rawDesc, err := os.ReadFile(descPath)
		if err != nil {
			return err
		}
		desc, cd, _, _, err := ldrcrypto.VerifyLineBootstrap(rawDesc)
		if err != nil {
			return err
		}
		trusted := cd
		if desc.Handover != nil {
			trusted = sha256.Sum256(rawDesc)
		}
		if expectedDescriptor != "" && !strings.EqualFold(expectedDescriptor, hex.EncodeToString(trusted[:])) {
			return errors.New("trusted descriptor fingerprint differs")
		}
		credKeys, err := ldrclient.GenerateCredentialKeys(alg)
		if err != nil {
			return err
		}
		reqID := make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, reqID); err != nil {
			return err
		}
		grant := ldrcrypto.JoinGrant{NamespaceID: ns, ActorLimit: limit, Reader: reader}
		req, err := ldrcrypto.SignJoinRequest(credKeys.Signing.Signer, ldrcrypto.JoinRequest{
			RequestID:        reqID,
			LineID:           desc.LineID,
			Generation:       1,
			DescriptorDigest: cd,
			EncryptionKey:    credKeys.Encryption.PublicKey(),
			Grant:            grant,
		})
		if err != nil {
			return err
		}
		reqDig, err := ldrcrypto.VerifyJoinRequest(req)
		if err != nil {
			return err
		}
		cl, err := ldrclient.InitClientDir(ldrclient.InitDirOptions{
			Dir:                   dir,
			DirKind:               ldrclient.DirKindMember,
			SignedDescriptor:      rawDesc,
			CredKeys:              credKeys,
			ExpectedGrant:         &grant,
			ExpectedJoinReq:       reqID,
			ExpectedJoinReqDigest: &reqDig,
			Activated:             false,
		})
		if err != nil {
			return err
		}
		_ = cl.Close()
		if err := ldrclient.SaveJoinRequest(outPath, req); err != nil {
			return err
		}
		sigFP, _ := ldrclient.KeyFingerprint(req.SigningKey)
		encFP, _ := ldrclient.KeyFingerprint(req.EncryptionKey)
		return json.NewEncoder(out).Encode(map[string]any{
			"request":         outPath,
			"cred_id":         hex.EncodeToString(req.CredID[:]),
			"sig_fingerprint": sigFP,
			"enc_fingerprint": encFP,
			"namespace":       ns,
			"actor_limit":     limit,
			"reader":          reader,
		})

	case "challenge":
		var opKeyPath, reqPath, outCh, outSec string
		rest, expectedSigning := takeFlag(rest, "--expect-signing", "")
		rest, expectedEncryption := takeFlag(rest, "--expect-encryption", "")
		rest, opKeyPath = takeFlag(rest, "--operator-key", "")
		rest, reqPath = takeFlag(rest, "--request", "")
		rest, outCh = takeFlag(rest, "--out-challenge", "")
		rest, outSec = takeFlag(rest, "--out-secret", "")
		if opKeyPath == "" || reqPath == "" || outCh == "" || outSec == "" {
			return errors.New("join challenge requires --operator-key, --request, --out-challenge, --out-secret")
		}
		if alias, err := ldrclient.PathsAlias(outCh, outSec); err != nil {
			return err
		} else if alias {
			return fmt.Errorf("%w: join challenge --out-challenge and --out-secret refer to the same destination %s", ldrclient.ErrOutputCollision, outCh)
		}
		for _, inPath := range []string{opKeyPath, reqPath} {
			if alias, err := ldrclient.PathsAlias(outCh, inPath); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: join challenge --out-challenge aliases input %s", ldrclient.ErrOutputCollision, inPath)
			}
			if alias, err := ldrclient.PathsAlias(outSec, inPath); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: join challenge --out-secret aliases input %s", ldrclient.ErrOutputCollision, inPath)
			}
		}
		if _, err := os.Lstat(outCh); err == nil {
			return fmt.Errorf("%w: %s", ldrclient.ErrOutputExists, outCh)
		} else if !os.IsNotExist(err) {
			return err
		}
		opKM, err := ldrclient.LoadSigningKey(opKeyPath)
		if err != nil {
			return err
		}
		req, reqDig, err := ldrclient.LoadJoinRequest(reqPath)
		if err != nil {
			return err
		}
		actualDigest := hex.EncodeToString(reqDig[:])
		rest, expectedDigest := takeFlag(rest, "--expect-request", actualDigest)
		if len(rest) != 0 {
			return fmt.Errorf("unexpected challenge arguments: %v", rest)
		}
		if !strings.EqualFold(expectedDigest, actualDigest) {
			return errors.New("join request differs from the inspected request digest")
		}
		for _, item := range []struct {
			want string
			key  ldrcrypto.PublicKey
		}{{expectedSigning, req.SigningKey}, {expectedEncryption, req.EncryptionKey}} {
			actual, err := ldrclient.KeyFingerprint(item.key)
			if err != nil {
				return err
			}
			if item.want != "" && !strings.EqualFold(actual, item.want) {
				return errors.New("workstation fingerprint differs from trusted value")
			}
		}
		// If --out-secret already exists while --out-challenge does not, allow
		// safe resume ONLY when --out-secret holds a valid matching ceremony for
		// this exact operator key and JoinRequest (retry after failed challenge write).
		if _, secStatErr := os.Lstat(outSec); secStatErr == nil {
			_, embeddedCh, err := ldrclient.LoadJoinSecretWithChallenge(outSec)
			if err != nil {
				return fmt.Errorf("%w: existing %s cannot resume join challenge: %v", ldrclient.ErrOutputExists, outSec, err)
			}
			if embeddedCh.RequestDigest != reqDig ||
				!bytes.Equal(embeddedCh.RequestID, req.RequestID) ||
				!bytes.Equal(embeddedCh.LineID, req.LineID) ||
				embeddedCh.Generation != req.Generation ||
				!embeddedCh.OperatorKey.Equal(opKM.Signer.PublicKey()) ||
				!embeddedCh.SigningKey.Equal(req.SigningKey) ||
				!embeddedCh.EncryptionKey.Equal(req.EncryptionKey) {
				return fmt.Errorf("%w: existing %s belongs to a different operator key or join request", ldrclient.ErrOutputExists, outSec)
			}
			if err := ldrclient.SaveJoinChallenge(outCh, embeddedCh); err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"challenge":    outCh,
				"secret":       outSec,
				"challenge_id": hex.EncodeToString(embeddedCh.ChallengeID),
				"resumed":      true,
			})
		} else if !os.IsNotExist(secStatErr) {
			return secStatErr
		}

		ch, sec, err := ldrcrypto.CreateJoinChallenge(opKM.Signer.PublicKey(), req)
		if err != nil {
			return err
		}
		// Persist the secret+challenge bundle FIRST (0600, non-clobbering) so a
		// failed challenge export can be retried without replacing the ceremony.
		if err := ldrclient.SaveJoinSecretWithChallenge(outSec, sec, ch); err != nil {
			return err
		}
		if err := ldrclient.SaveJoinChallenge(outCh, ch); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"challenge":    outCh,
			"secret":       outSec,
			"challenge_id": hex.EncodeToString(ch.ChallengeID),
			"resumed":      false,
		})

	case "prove":
		var dir, opPubPath, reqPath, chPath, outPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, opPubPath = takeFlag(rest, "--operator-pub", "")
		rest, reqPath = takeFlag(rest, "--request", "")
		rest, chPath = takeFlag(rest, "--challenge", "")
		rest, outPath = takeFlag(rest, "--out", "")
		if dir == "" || opPubPath == "" || reqPath == "" || chPath == "" || outPath == "" {
			return errors.New("join prove requires --dir, --operator-pub, --request, --challenge, --out")
		}
		for _, inPath := range []string{opPubPath, reqPath, chPath, filepath.Join(dir, "cred.key")} {
			if alias, err := ldrclient.PathsAlias(outPath, inPath); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%w: join prove --out aliases input %s", ldrclient.ErrOutputCollision, inPath)
			}
		}
		ck, err := ldrclient.LoadCredentialKeys(filepath.Join(dir, "cred.key"))
		if err != nil {
			return err
		}
		opPub, err := ldrclient.LoadPublicKey(opPubPath)
		if err != nil {
			return err
		}
		req, _, err := ldrclient.LoadJoinRequest(reqPath)
		if err != nil {
			return err
		}
		ch, err := ldrclient.LoadJoinChallenge(chPath)
		if err != nil {
			return err
		}
		pr, err := ldrcrypto.RespondJoinChallenge(ck.Signing.Signer, ck.Encryption, opPub, req, ch)
		if err != nil {
			return err
		}
		if err := ldrclient.SaveJoinProof(outPath, pr); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"proof":        outPath,
			"challenge_id": hex.EncodeToString(pr.ChallengeID),
		})

	case "enroll":
		var dir, opKeyPath, reqPath, chPath, secPath, proofPath string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, opKeyPath = takeFlag(rest, "--operator-key", "")
		rest, reqPath = takeFlag(rest, "--request", "")
		rest, chPath = takeFlag(rest, "--challenge", "")
		rest, secPath = takeFlag(rest, "--secret", "")
		rest, proofPath = takeFlag(rest, "--proof", "")
		if dir == "" || opKeyPath == "" || reqPath == "" || chPath == "" || secPath == "" || proofPath == "" {
			return errors.New("join enroll requires --dir, --operator-key, --request, --challenge, --secret, --proof")
		}
		opKM, err := ldrclient.LoadSigningKey(opKeyPath)
		if err != nil {
			return err
		}
		req, reqDig, err := ldrclient.LoadJoinRequest(reqPath)
		if err != nil {
			return err
		}
		ch, err := ldrclient.LoadJoinChallenge(chPath)
		if err != nil {
			return err
		}
		sec, err := ldrclient.LoadJoinSecret(secPath)
		if err != nil {
			return err
		}
		pr, err := ldrclient.LoadJoinProof(proofPath)
		if err != nil {
			return err
		}
		if err := ldrcrypto.VerifyJoinProof(opKM.Signer.PublicKey(), req, ch, sec, pr); err != nil {
			return fmt.Errorf("P3 proof verification failed: %w", err)
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		desc, digest, _, _ := cl.Descriptor()
		if req.DescriptorDigest != digest || !bytes.Equal(req.LineID, desc.LineID) {
			return errors.New("join request belongs to a different line or descriptor")
		}
		cl.AttachOperatorKey(opKM)

		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
		if err != nil {
			return err
		}
		defer sess.Close()
		if _, err := cl.Anchor(ctx, sess); err != nil {
			return err
		}
		skC, _ := req.SigningKey.ToCBOR()
		ekC, _ := req.EncryptionKey.ToCBOR()
		opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
			Action: action, Origin: ldrcore.OriginOperator, OpType: "credential_enroll",
			Fields: ldrcrypto.Map{
				{Key: "cred_id", Value: req.CredID[:]},
				{Key: "encryption_key", Value: ekC},
				{Key: "grant", Value: ldrcrypto.Map{
					{Key: "actor_limit", Value: req.Grant.ActorLimit},
					{Key: "namespace_id", Value: req.Grant.NamespaceID},
					{Key: "reader", Value: req.Grant.Reader},
				}},
				{Key: "join_request_digest", Value: reqDig[:]},
				{Key: "join_request_id", Value: req.RequestID},
				{Key: "signing_key", Value: skC},
			},
		})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, sess, opID)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("credential_enroll did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
		}
		_, _ = cl.Sync(ctx, sess)
		return json.NewEncoder(out).Encode(map[string]any{
			"op_id": opID, "seq": rep.Outcome.Seq, "cred_id": hex.EncodeToString(req.CredID[:]),
		})

	case "revoke":
		return ldrJoinRevokeCLI(rest, out)

	case "activate":
		var dir string
		rest, dir = takeFlag(rest, "--dir", "")
		if dir == "" {
			return errors.New("join activate requires --dir <client-dir>")
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			return err
		}
		defer sess.Close()
		if err := cl.VerifyEnrollmentAndActivate(ctx, sess); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(cl.Status())

	default:
		return fmt.Errorf("unknown join subcommand %q", sub)
	}
}

func ldrEpochCLI(args []string, out io.Writer) error {
	return ldrEpochAction(args, out, "epoch_activate", nil)
}

func ldrEpochAction(args []string, out io.Writer, action string, alreadyActive func(*ldrclient.Client) bool) error {
	if len(args) == 0 || args[0] != "activate" {
		return errors.New("usage: yip ldr epoch activate --dir <enrolled-reader-dir> --operator-key <file>")
	}
	rest := args[1:]
	var dir, opKeyPath string
	rest, dir = takeFlag(rest, "--dir", "")
	rest, opKeyPath = takeFlag(rest, "--operator-key", "")
	if dir == "" || opKeyPath == "" {
		return errors.New("epoch activate requires --dir and --operator-key")
	}
	opKM, err := ldrclient.LoadSigningKey(opKeyPath)
	if err != nil {
		return err
	}
	cl, err := openLDRCommandClient(dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	cl.AttachOperatorKey(opKM)

	ctx, cancel := ldrTimeoutCtx()
	defer cancel()
	sess, err := cl.Dial(ctx, ldrcrypto.PrincipalOperator)
	if err != nil {
		return err
	}
	defer sess.Close()
	if _, err := cl.Anchor(ctx, sess); err != nil {
		return err
	}
	if alreadyActive != nil && alreadyActive(cl) {
		return nil
	}
	opID, _, err := cl.ComposeEpochActivate(action)
	if err != nil {
		return err
	}
	rep, err := cl.Send(ctx, sess, opID)
	if err != nil {
		return err
	}
	if rep.Outcome.Kind != ldrcore.Committed {
		return fmt.Errorf("key_epoch_activate did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
	}
	_, _ = cl.Sync(ctx, sess)
	return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq, "key_epoch": cl.State().Line.KeyEpoch})
}

func ldrSyncCLI(args []string, out io.Writer) error {
	var dir, role, keyPath string
	args, dir = takeFlag(args, "--dir", "")
	args, role = takeFlag(args, "--role", ldrcrypto.PrincipalCredential)
	args, keyPath = takeFlag(args, "--key", "")
	doProject := hasFlag(args, "--project")
	doScan := hasFlag(args, "--scan")
	if dir == "" {
		return errors.New("sync requires --dir <client-dir>")
	}
	cl, err := openLDRCommandClient(dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	if keyPath != "" {
		km, err := ldrclient.LoadSigningKey(keyPath)
		if err != nil {
			return err
		}
		if role == ldrcrypto.PrincipalRoot {
			cl.AttachRootKey(km)
		} else {
			cl.AttachOperatorKey(km)
		}
	}
	ctx, cancel := ldrTimeoutCtx()
	defer cancel()
	sess, err := cl.Dial(ctx, role)
	if err != nil {
		return err
	}
	defer sess.Close()
	applied, err := cl.Sync(ctx, sess)
	if err != nil {
		return err
	}
	if doProject {
		if err := cl.Project(ctx, sess); err != nil {
			return err
		}
	}
	noticesAdded := 0
	if doScan {
		noticesAdded, err = cl.ScanDelivery()
		if err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"applied":       applied,
		"notices_added": noticesAdded,
		"deliverable":   cl.DeliverableNotices(),
		"status":        cl.Status(),
	})
}

func ldrActorCLI(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: yip ldr actor <declare|remove|addressing|list> --dir <client-dir> ...")
	}
	if args[0] != "declare" {
		return ldrActorExtraCLI(args[0], args[1:], out)
	}
	rest := args[1:]
	var dir, actorID, ns string
	rest, dir = takeFlag(rest, "--dir", "")
	rest, actorID = takeFlag(rest, "--actor", "")
	rest, ns = takeFlag(rest, "--namespace", "")
	if dir == "" || actorID == "" {
		return errors.New("actor declare requires --dir and --actor")
	}
	cl, err := openLDRCommandClient(dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	ctx, cancel := ldrTimeoutCtx()
	defer cancel()
	sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
	if err != nil {
		return err
	}
	defer sess.Close()
	if _, err := cl.Anchor(ctx, sess); err != nil {
		return err
	}
	if ns == "" {
		cid, ok := cl.CredID()
		if !ok {
			return errors.New("no credential loaded")
		}
		cr := cl.State().Line.Credentials[hex.EncodeToString(cid[:])]
		if cr == nil {
			return errors.New("credential not enrolled")
		}
		ns = cr.Namespace
	}
	opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
		Action: "actor_declare:" + actorID, Origin: ldrcore.OriginCredential, OpType: "actor_declare",
		Fields: ldrcrypto.Map{{Key: "actor_id", Value: actorID}, {Key: "label", Value: false}, {Key: "namespace_id", Value: ns}},
	})
	if err != nil {
		return err
	}
	rep, err := cl.Send(ctx, sess, opID)
	if err != nil {
		return err
	}
	if rep.Outcome.Kind != ldrcore.Committed {
		return fmt.Errorf("actor_declare did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
	}
	_, _ = cl.Sync(ctx, sess)
	return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq, "actor": actorID, "namespace": ns})
}

func ldrCallCLI(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: yip ldr call <open|say> ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "open":
		var dir, from, to, callID, subject, body string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, from = takeFlag(rest, "--from", "")
		rest, to = takeFlag(rest, "--to", "")
		rest, callID = takeFlag(rest, "--call", "")
		rest, subject = takeFlag(rest, "--subject", "")
		rest, body = takeFlag(rest, "--body", "")
		if dir == "" || from == "" || to == "" || callID == "" {
			return errors.New("call open requires --dir, --from, --to, --call")
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			return err
		}
		defer sess.Close()
		if _, err := cl.Anchor(ctx, sess); err != nil {
			return err
		}
		pt, _ := json.Marshal(map[string]string{"subject": subject, "body": body})
		opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
			Action: "call_open:" + callID, Origin: ldrcore.OriginActor, OpType: "call_open",
			ActorID:   from,
			Fields:    ldrcrypto.Map{{Key: "call_id", Value: callID}, {Key: "to", Value: to}},
			Plaintext: pt,
		})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, sess, opID)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("call_open did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
		}
		_, _ = cl.Sync(ctx, sess)
		return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq, "call": callID})

	case "say":
		var dir, from, callID, body string
		rest, dir = takeFlag(rest, "--dir", "")
		rest, from = takeFlag(rest, "--from", "")
		rest, callID = takeFlag(rest, "--call", "")
		rest, body = takeFlag(rest, "--body", "")
		barge := hasFlag(rest, "--barge")
		if dir == "" || from == "" || callID == "" {
			return errors.New("call say requires --dir, --from, --call")
		}
		cl, err := openLDRCommandClient(dir)
		if err != nil {
			return err
		}
		defer cl.Close()
		ctx, cancel := ldrTimeoutCtx()
		defer cancel()
		sess, err := cl.Dial(ctx, ldrcrypto.PrincipalCredential)
		if err != nil {
			return err
		}
		defer sess.Close()
		if _, err := cl.Anchor(ctx, sess); err != nil {
			return err
		}
		callObj := cl.State().Calls[callID]
		if callObj == nil {
			return fmt.Errorf("unknown call %q in verified state", callID)
		}
		pt, _ := json.Marshal(map[string]string{"body": body})
		opID, err := cl.ComposeAndPersist(ldrclient.ComposeParams{
			Action: "call_turn:" + callID, Origin: ldrcore.OriginActor, OpType: "call_turn",
			ActorID:   from,
			Expect:    ldrcrypto.ExpectMap{"turn_count": uint64(callObj.TurnCount)},
			Fields:    ldrcrypto.Map{{Key: "barge", Value: barge}, {Key: "call_id", Value: callID}},
			Plaintext: pt,
		})
		if err != nil {
			return err
		}
		rep, err := cl.Send(ctx, sess, opID)
		if err != nil {
			return err
		}
		if rep.Outcome.Kind != ldrcore.Committed {
			return fmt.Errorf("call_turn did not commit: %s %s %s", rep.Class, rep.Code, rep.Outcome.Reason)
		}
		_, _ = cl.Sync(ctx, sess)
		return json.NewEncoder(out).Encode(map[string]any{"op_id": opID, "seq": rep.Outcome.Seq, "call": callID})

	default:
		return ldrCallExtraCLI(sub, rest, out)
	}
}

func ldrStatusCLI(args []string, out io.Writer) error {
	var dir string
	args, dir = takeFlag(args, "--dir", "")
	if dir == "" {
		return errors.New("status requires --dir <client-dir>")
	}
	cl, err := openLDRCommandClient(dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	return json.NewEncoder(out).Encode(map[string]any{
		"status":      cl.Status(),
		"deliverable": cl.DeliverableNotices(),
		"stops":       cl.Stops(),
	})
}
