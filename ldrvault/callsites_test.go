package ldrvault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Who makes a signature at a call site today. The vault's purpose lists in
// operator.go are derived from this table and held to it.
const (
	byOperator   = 1 << iota // an operator key
	byMember                 // a member credential's signing key
	byRoot                   // a root key
	byNoVaultKey             // a key that never lives in a vault
)

type signingSite struct {
	purpose string // the value the purpose expression has at this site
	keys    int
	// forwards is set for a function that passes its own purpose parameter on.
	// Its callers are the sites that count.
	forwards bool
}

// Every non-test call of ldrcrypto.SignDomain and ldrcrypto.SignSessionRequest
// in the module, by "file|function called|purpose expression".
var signingSites = map[string]signingSite{
	"ldr_wizard_enroll.go|SignDomain|invitePurpose": {purpose: "yip.ldr.workstation-invitation", keys: byOperator},

	"ldrcrypto/envelope.go|SignDomain|PurposeDescriptorSig":         {purpose: "ldr.creation-descriptor.sig", keys: byRoot},
	"ldrcrypto/envelope.go|SignDomain|PurposeIntentSignatureDigest": {purpose: "ldr.intent-signature.digest", keys: byOperator | byMember | byRoot},
	"ldrcrypto/envelope.go|SignDomain|PurposeJoinReqSig":            {purpose: "ldr.join-request.sig", keys: byMember},
	"ldrcrypto/envelope.go|SignDomain|PurposeJoinProofSig":          {purpose: "ldr.join-proof.sig", keys: byMember},
	"ldrcrypto/envelope.go|SignDomain|PurposeSessionAuth":           {purpose: "ldr.session-auth", keys: byOperator | byMember | byRoot},
	"ldrcrypto/envelope.go|SignDomain|purpose":                      {forwards: true}, // inside SignSessionRequest
	"ldrcrypto/register.go|SignDomain|PurposeRegister":              {purpose: "ldr.register", keys: byMember},
	"ldrcrypto/handover.go|SignDomain|handoverPurpose":              {purpose: "ldr.origin-handover", keys: byRoot},

	"ldrrelay/server.go|SignSessionRequest|ldrcrypto.PurposeAnchorRequest": {purpose: "ldr.anchor-request", keys: byOperator | byMember | byRoot},
	"ldrrelay/server.go|SignSessionRequest|ldrcrypto.PurposeQuery":         {purpose: "ldr.query", keys: byOperator | byMember | byRoot},
	// The pairing key comes out of a ticket and is thrown away with it.
	"ldrrelay/pair.go|SignDomain|PurposePairTurn": {purpose: "yip.ldr.pair.turn", keys: byNoVaultKey},

	"internal/modem/session.go|SignDomain|purpose": {purpose: "yip.modem.peer-channel", keys: byMember},

	// A blue card is issued by an operator of the source line, and the machine
	// it was sealed to signs the evidence with its credential there.
	"ldrcard/blue.go|SignDomain|PurposeBlueIssue":       {purpose: "yip.card.blue.issue", keys: byOperator},
	"ldrcard/request.go|SignDomain|PurposeBlueEvidence": {purpose: "yip.card.blue.evidence", keys: byMember},
}

// Purposes the vault's lists carry for code that is not written yet. When the
// code arrives its call sites go into the table above and the entry leaves
// this one; the test fails until both are done. There are none at present.
var plannedPurposes = map[string]int{}

// The only non-test calls of a SignRaw method. Every vault handle assumes that
// what it is asked to sign is a pre-commitment built by SignDomain. A new
// caller of SignRaw would make that assumption false.
var signRawCallers = []string{
	"ldrcrypto/sign.go|SignDomain",
	"ldrvault/body.go|signRaw", // the vault's own P-256 key signing what a handle already checked
}

type foundSite struct {
	key     string
	dir     string
	expr    ast.Expr
	pos     string
	callee  string
	exprStr string
}

func TestSigningCallSitesAreClassified(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	consts := map[string]map[string]string{} // directory -> constant name -> string value
	var sites []foundSite
	var rawCallers []string

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir := filepath.ToSlash(filepath.Dir(rel))
		if consts[dir] == nil {
			consts[dir] = map[string]string{}
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if v, err := strconv.Unquote(lit.Value); err == nil {
							consts[dir][n.Name] = v
						}
					}
				}
			}
		}
		inLdrcrypto := file.Name.Name == "ldrcrypto"
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := ""
				switch f := call.Fun.(type) {
				case *ast.Ident:
					if inLdrcrypto {
						callee = f.Name
					}
				case *ast.SelectorExpr:
					if f.Sel.Name == "SignRaw" {
						rawCallers = append(rawCallers, rel+"|"+fn.Name.Name)
						return true
					}
					if x, ok := f.X.(*ast.Ident); ok && x.Name == "ldrcrypto" {
						callee = f.Sel.Name
					}
				}
				if callee != "SignDomain" && callee != "SignSessionRequest" {
					return true
				}
				if len(call.Args) < 2 {
					t.Errorf("%s: %s called with %d arguments", fset.Position(call.Pos()), callee, len(call.Args))
					return true
				}
				// Every handle signs version 1 of a purpose and nothing else.
				if callee == "SignDomain" && (len(call.Args) < 3 || types.ExprString(call.Args[2]) != "1") {
					t.Errorf("%s: SignDomain with a version that is not the literal 1; the vault's handles sign version %d only",
						fset.Position(call.Pos()), signVersion)
				}
				expr := types.ExprString(call.Args[1])
				sites = append(sites, foundSite{
					key: rel + "|" + callee + "|" + expr, dir: dir, expr: call.Args[1],
					pos: fset.Position(call.Pos()).String(), callee: callee, exprStr: expr,
				})
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) < len(signingSites) {
		t.Fatalf("found %d signing call sites, the table has %d: the search is broken or code was removed", len(sites), len(signingSites))
	}

	// resolve gives the string a purpose expression stands for at a site.
	resolve := func(s foundSite) (string, bool) {
		switch e := s.expr.(type) {
		case *ast.BasicLit:
			v, err := strconv.Unquote(e.Value)
			return v, err == nil
		case *ast.Ident:
			v, ok := consts[s.dir][e.Name]
			return v, ok
		case *ast.SelectorExpr:
			if x, ok := e.X.(*ast.Ident); ok {
				v, ok := consts[x.Name][e.Sel.Name]
				return v, ok
			}
		}
		return "", false
	}

	seen := map[string]bool{}
	who := map[string]int{} // purpose -> everyone who signs it
	for _, s := range sites {
		class, known := signingSites[s.key]
		if !known {
			t.Errorf("%s: a signing call that ldrvault has not classified: %s(…, %s, …).\n"+
				"Decide which keys make this signature, put the purpose on the matching list in ldrvault/operator.go, "+
				"and add the site to signingSites in this file.", s.pos, s.callee, s.exprStr)
			continue
		}
		seen[s.key] = true
		value, ok := resolve(s)
		if class.forwards {
			if ok {
				t.Errorf("%s: classified as forwarding a parameter, but %s is the constant %q", s.pos, s.exprStr, value)
			}
			continue
		}
		if !ok {
			t.Errorf("%s: cannot tell which purpose %s is; classify the site by a constant", s.pos, s.exprStr)
			continue
		}
		if value != class.purpose {
			t.Errorf("%s: %s is %q, the table says %q", s.pos, s.exprStr, value, class.purpose)
			continue
		}
		who[class.purpose] |= class.keys
	}
	for key := range signingSites {
		if !seen[key] {
			t.Errorf("signingSites lists %q, which is no longer in the code", key)
		}
	}
	for p, keys := range plannedPurposes {
		if _, used := who[p]; used {
			t.Errorf("purpose %q has a call site now; take it out of plannedPurposes", p)
		}
		who[p] |= keys
	}

	// The lists in operator.go say exactly what the table says.
	lists := []struct {
		name string
		bit  int
		list []string
	}{
		{"operatorDigestPurposes", byOperator, operatorDigestPurposes},
		{"memberPurposes", byMember, memberPurposes},
		{"rootPurposes", byRoot, rootPurposes},
	}
	for p, keys := range who {
		for _, l := range lists {
			want := keys&l.bit != 0
			if l.bit == byOperator && p == purposeIntent {
				// An operator's intents are signed through Grant.SignIntentBody,
				// which sees the body. The digest list must not carry them.
				want = false
			}
			if got := slices.Contains(l.list, p); got != want {
				t.Errorf("purpose %q: on %s is %v, the call sites say %v", p, l.name, got, want)
			}
		}
		if keys&byNoVaultKey != 0 && keys != byNoVaultKey {
			t.Errorf("purpose %q is signed by a vault key and by a key outside any vault", p)
		}
	}
	for _, l := range lists {
		for _, p := range l.list {
			if _, ok := who[p]; !ok {
				t.Errorf("%s carries %q, which no call site and no plan accounts for", l.name, p)
			}
		}
		if dup := len(l.list) - len(slices.Compact(slices.Sorted(slices.Values(l.list)))); dup != 0 {
			t.Errorf("%s has %d duplicate entries", l.name, dup)
		}
	}
	sort.Strings(rawCallers)
	want := slices.Clone(signRawCallers)
	sort.Strings(want)
	if !slices.Equal(rawCallers, want) {
		t.Errorf("non-test callers of a SignRaw method:\n  found %v\n  want  %v\n"+
			"Every vault handle assumes that only ldrcrypto.SignDomain calls SignRaw.", rawCallers, want)
	}
}
