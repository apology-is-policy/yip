package main

import (
	"reflect"
	"testing"
)

func TestEnrollmentFormPassesTrustedFingerprintsAsValues(t *testing.T) {
	for _, a := range actions {
		if a.command != "ldr join challenge" {
			continue
		}
		values := []string{"/credentials/operator key", "join.req", "reviewed-digest", "sig-fingerprint", "enc-fingerprint", "challenge", "secret"}
		args, _, err := a.arguments(values)
		want := []string{"ldr", "join", "challenge", "--operator-key", values[0], "--request", values[1], "--expect-request", values[2], "--expect-signing", values[3], "--expect-encryption", values[4], "--out-challenge", values[5], "--out-secret", values[6]}
		if err != nil || !reflect.DeepEqual(args, want) {
			t.Fatalf("challenge: %q, %v", args, err)
		}
		values[2] = ""
		if _, _, err := a.arguments(values); err == nil {
			t.Fatal("missing trust comparison accepted")
		}
		return
	}
	t.Fatal("missing enrollment form")
}

func TestAgentSetupRespectsProviderAndAttachment(t *testing.T) {
	values := []string{"garden", "codex", "reviewer", "Codex profile", "", "review-desk", "", "", "", "", ""}
	args, _, err := agentArguments(values)
	if err != nil || !reflect.DeepEqual(args, []string{"install", "--line", "garden", "--as", "reviewer", "--runtime", "codex", "--profile", "review-desk"}) {
		t.Fatalf("profile install: %q %v", args, err)
	}
	values[1] = "claude"
	if _, _, err = agentArguments(values); err == nil {
		t.Fatal("Claude profile accepted")
	}
	values[3] = "New worktree"
	values[5] = ""
	if _, _, err = agentArguments(values); err == nil {
		t.Fatal("empty new worktree path accepted")
	}
	values[3] = "This folder"
	values[1] = "claude"
	args, _, err = agentArguments(values)
	if err != nil || !reflect.DeepEqual(args, []string{"install", "--line", "garden", "--as", "reviewer", "--runtime", "claude-rewake", "--local", "--instructions", "local", "--exclude-local"}) {
		t.Fatalf("default Claude install: %q %v", args, err)
	}
	values[1] = "agy"
	args, _, err = agentArguments(values)
	if err != nil || !reflect.DeepEqual(args, []string{"install", "--line", "garden", "--as", "reviewer", "--runtime", "agy", "--instructions", "local", "--exclude-local"}) {
		t.Fatalf("automatic checkout registration: %q %v", args, err)
	}
}

func TestActionArgumentsExpandFilesystemFieldsOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, tt := range []struct{ action, flag, input, want string }{
		{"Prove workstation keys", "--operator-pub", "~/key dir/op.pub", home + "/key dir/op.pub"},
		{"Authorize operator", "--operator-pub", "~/op.pub", home + "/op.pub"},
		{"Monitor local admin socket", "--admin-sock", "~/admin.sock", home + "/admin.sock"},
		{"Serve in this terminal", "--tunnel-listen", "unix:~/relay.sock", "unix:" + home + "/relay.sock"},
		{"Serve in this terminal", "--tunnel-listen", "127.0.0.1:8080", "127.0.0.1:8080"},
		{"Open call", "--body", "~/literal", "~/literal"},
	} {
		t.Run(tt.action+"/"+tt.flag, func(t *testing.T) {
			for _, a := range actions {
				if a.label != tt.action {
					continue
				}
				values := make([]string, len(a.fields))
				for i, f := range a.fields {
					if f.flag == tt.flag {
						values[i] = tt.input
					} else if !f.optional {
						values[i] = "fixture"
					}
				}
				args, _, err := a.arguments(values)
				if err != nil {
					t.Fatal(err)
				}
				for i, arg := range args {
					if arg == tt.flag && i+1 < len(args) && args[i+1] == tt.want {
						return
					}
				}
				t.Fatalf("missing %q = %q in %q", tt.flag, tt.want, args)
			}
			t.Fatal("missing form")
		})
	}
}

func TestWizardSeatUsesActivatedClient(t *testing.T) {
	for _, a := range actions {
		if a.command == "@wizard-attach" {
			got, _, err := a.arguments([]string{"/tmp/station one", "office", "codex", "alice"})
			want := []string{"ldr", "attach", "--dir", "/tmp/station one/client", "--line", "office", "--as", "codex", "--actor", "alice"}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("attach: %q %v", got, err)
			}
			return
		}
	}
	t.Fatal("missing local attachment step")
}

func TestPairJoinPassesSecretTicketOverStdinNeverArgv(t *testing.T) {
	for _, a := range actions {
		if a.group == "Join a line" && a.label == "Pair through relay" {
			secret := "yip-pair://relay.example.org/v1/tunnel#SUPERSECRETFRAGMENT"
			args, body, err := a.arguments([]string{"/tmp/ws-one", secret, "alice-codex"})
			if err != nil {
				t.Fatal(err)
			}
			wantArgs := []string{"ldr", "wizard", "pair-join", "--wait", "--workspace", "/tmp/ws-one", "--ticket-stdin", "--actor", "alice-codex"}
			if !reflect.DeepEqual(args, wantArgs) {
				t.Fatalf("args = %q, want %q", args, wantArgs)
			}
			if body != secret {
				t.Fatalf("stdin body = %q, want secret ticket", body)
			}
			for _, arg := range args {
				if arg == secret {
					t.Fatal("secret ticket leaked into process argv")
				}
			}

			// Resume mode: blank ticket omits --ticket-stdin and passes empty stdin.
			resArgs, resBody, err := a.arguments([]string{"/tmp/ws-one", "", ""})
			if err != nil {
				t.Fatal(err)
			}
			wantResume := []string{"ldr", "wizard", "pair-join", "--wait", "--workspace", "/tmp/ws-one"}
			if !reflect.DeepEqual(resArgs, wantResume) || resBody != "" {
				t.Fatalf("resume = (%q, %q), want (%q, empty)", resArgs, resBody, wantResume)
			}
			return
		}
	}
	t.Fatal("missing Join a line / Pair through relay form")
}

func TestProgressStreamExtractsFramedUpdatesWithoutPollutingOutput(t *testing.T) {
	var out displayOutput
	var updates []string
	ps := &progressStream{
		out: &out,
		onProgress: func(msg string) {
			updates = append(updates, msg)
		},
	}
	_, _ = ps.Write([]byte("\x1eJoining relay\nCode abc-123"))
	_, _ = ps.Write([]byte("\x1eyip: actual error line\n\x1eSecond progress\x1e"))
	if !reflect.DeepEqual(updates, []string{"Joining relay\nCode abc-123", "Second progress"}) {
		t.Fatalf("updates = %q", updates)
	}
	if got := out.buf.String(); got != "yip: actual error line\n" {
		t.Fatalf("display output = %q", got)
	}
}

func TestPairCancelSupportsOptionalCoOperatorCredentials(t *testing.T) {
	for _, a := range actions {
		if a.group == "Invite a workstation" && a.label == "Cancel relay invitation" {
			defArgs, _, err := a.arguments([]string{"/tmp/inv-one", "", ""})
			if err != nil {
				t.Fatal(err)
			}
			wantDef := []string{"ldr", "wizard", "pair-cancel", "--workspace", "/tmp/inv-one"}
			if !reflect.DeepEqual(defArgs, wantDef) {
				t.Fatalf("default args = %q, want %q", defArgs, wantDef)
			}

			overrideArgs, _, err := a.arguments([]string{"/tmp/inv-one", "/tmp/op-admin", "/tmp/op2.key"})
			if err != nil {
				t.Fatal(err)
			}
			wantOverride := []string{"ldr", "wizard", "pair-cancel", "--workspace", "/tmp/inv-one", "--admin-dir", "/tmp/op-admin", "--operator-key", "/tmp/op2.key"}
			if !reflect.DeepEqual(overrideArgs, wantOverride) {
				t.Fatalf("override args = %q, want %q", overrideArgs, wantOverride)
			}
			return
		}
	}
	t.Fatal("missing Invite a workstation / Cancel relay invitation form")
}

func TestNativeTrunkFormAcceptsActivePBX(t *testing.T) {
	for _, a := range actions {
		if a.command != "@trunk" {
			continue
		}
		if !availableOnPBX(a) {
			t.Fatal("Trunk form disabled on a workstation PBX Line")
		}
		values := []string{pbxLabel + "studio", "/client", "", ""}
		args, _, err := a.arguments(values)
		if err != nil || !reflect.DeepEqual(args, []string{"pbx", "trunk", "status", "studio"}) {
			t.Fatalf("PBX form: %v %v", args, err)
		}
		values[0] = pbxLabel + "../other"
		if _, _, err = a.arguments(values); err == nil {
			t.Fatal("invalid PBX name accepted")
		}
		return
	}
	t.Fatal("Trunk form missing")
}
