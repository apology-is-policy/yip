package ldrcrypto

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// forgetStrictPoints empties the memory of points that passed and gives the
// test a memory of the size it asks for.
func forgetStrictPoints(t testing.TB, kept int) {
	t.Helper()
	strictPoints.Lock()
	before := strictPointsKept
	strictPointsKept = kept
	clear(strictPoints.passed)
	strictPoints.Unlock()
	t.Cleanup(func() {
		strictPoints.Lock()
		strictPointsKept = before
		clear(strictPoints.passed)
		strictPoints.Unlock()
	})
}

func strictPointRemembered(b []byte) bool {
	if len(b) != Ed25519PublicKeySize {
		return false
	}
	strictPoints.RLock()
	defer strictPoints.RUnlock()
	_, ok := strictPoints.passed[[Ed25519PublicKeySize]byte(b)]
	return ok
}

func strictPointsRemembered() int {
	strictPoints.RLock()
	defer strictPoints.RUnlock()
	return len(strictPoints.passed)
}

func seededPoint(t testing.TB, seed byte) []byte {
	t.Helper()
	key, err := NewEd25519PrivateKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return key.PublicKey().Bytes
}

// sameAnswer checks a point the remembering way three times against the check
// itself: the same verdict, and for a refusal the same words.
func sameAnswer(t *testing.T, name string, point []byte) error {
	t.Helper()
	var want error
	if len(point) == Ed25519PublicKeySize {
		want = checkEd25519PointStrict(point)
	}
	for round := 1; round <= 3; round++ {
		got := validateEd25519PointStrict(point)
		if len(point) != Ed25519PublicKeySize {
			if !errors.Is(got, ErrInvalidKey) {
				t.Fatalf("%s, round %d: a point of %d bytes was not refused: %v", name, round, len(point), got)
			}
			want = got
			continue
		}
		if (got == nil) != (want == nil) {
			t.Fatalf("%s, round %d: the check says %v, remembering says %v", name, round, want, got)
		}
		if got != nil && (got.Error() != want.Error() || !errors.Is(got, ErrInvalidKey)) {
			t.Fatalf("%s, round %d: refused with %q, the check says %q", name, round, got, want)
		}
	}
	if remembered := strictPointRemembered(point); remembered != (want == nil) {
		t.Fatalf("%s: verdict %v, remembered %v", name, want, remembered)
	}
	return want
}

// A point that passed is remembered and one that failed never is: each gets
// the verdict of the check itself, however often it is asked.
func TestStrictPointsRememberOnlyWhatPassed(t *testing.T) {
	forgetStrictPoints(t, 1<<10)
	good := map[string]string{
		"RFC 8032 test 1": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		"RFC 8032 test 2": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		"RFC 8032 test 3": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
	}
	for name, point := range good {
		if err := sameAnswer(t, name, mustHex(t, point)); err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
	bad := map[string]string{
		"order 1":         "0100000000000000000000000000000000000000000000000000000000000000",
		"order 2":         "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"order 4":         "0000000000000000000000000000000000000000000000000000000000000000",
		"order 4, minus":  "0000000000000000000000000000000000000000000000000000000000000080",
		"order 8, a":      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"order 8, b":      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"order 8, c":      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"order 8, d":      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"y is p":          "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"y is p plus 1":   "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"minus zero at 1": "0100000000000000000000000000000000000000000000000000000000000080",
		"31 bytes":        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"33 bytes":        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00",
	}
	for name, point := range bad {
		if err := sameAnswer(t, name, mustHex(t, point)); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
	if got := strictPointsRemembered(); got != len(good) {
		t.Fatalf("%d points are remembered, want the %d that passed", got, len(good))
	}
}

// A point that passed is not checked again, which is what the memory is for.
// A point that failed is checked each time it is asked for.
func TestStrictPointIsCheckedOnce(t *testing.T) {
	forgetStrictPoints(t, 1<<10)
	checks := 0
	strictPointCheck = func(b []byte) error {
		checks++
		return checkEd25519PointStrict(b)
	}
	t.Cleanup(func() { strictPointCheck = checkEd25519PointStrict })
	good, bad := seededPoint(t, 3), mustHex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	for round := 1; round <= 5; round++ {
		if err := validateEd25519PointStrict(good); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	if checks != 1 {
		t.Fatalf("a point that passed was checked %d times in five rounds, want once", checks)
	}
	// As a key and as the R of a signature it is the same point.
	if err := (PublicKey{Alg: AlgEd25519, Bytes: good}).Validate(); err != nil || checks != 1 {
		t.Fatalf("the same point as a key: %v, %d checks", err, checks)
	}
	for round := 1; round <= 3; round++ {
		if err := validateEd25519PointStrict(bad); err == nil {
			t.Fatalf("round %d: a point that is no point passed", round)
		}
	}
	if checks != 4 {
		t.Fatalf("a point that failed three times was checked %d times, want 3", checks-1)
	}
}

// A point is remembered by all of its 32 bytes. One that differs from a
// remembered point in a single byte is checked for itself, and about half of
// those are not on the curve.
func TestStrictPointNextToARememberedOne(t *testing.T) {
	forgetStrictPoints(t, 1<<10)
	point := seededPoint(t, 7)
	if err := validateEd25519PointStrict(point); err != nil || !strictPointRemembered(point) {
		t.Fatalf("the point of the seed: %v, remembered %v", err, strictPointRemembered(point))
	}
	for _, at := range []int{0, 15, 30, 31} {
		refused := 0
		for change := 1; change < 256; change += 6 {
			near := bytes.Clone(point)
			near[at] ^= byte(change)
			if sameAnswer(t, "a point next to a remembered one", near) != nil {
				refused++
			}
		}
		if refused == 0 {
			t.Fatalf("no point that differs in byte %d was refused, so this test shows nothing there", at)
		}
	}
}

// The memory has an end. At the end everything is forgotten, and a forgotten
// point passes again by the check.
func TestStrictPointsHaveAnEnd(t *testing.T) {
	const kept = 8
	forgetStrictPoints(t, kept)
	var points [][]byte
	for seed := byte(1); seed <= 3*kept; seed++ {
		point := seededPoint(t, seed)
		points = append(points, point)
		if err := validateEd25519PointStrict(point); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if got := strictPointsRemembered(); got > kept || got < 1 {
			t.Fatalf("after %d points %d are remembered, want between 1 and %d", seed, got, kept)
		}
		if !strictPointRemembered(point) {
			t.Fatalf("seed %d: the point that just passed is not remembered", seed)
		}
	}
	if strictPointRemembered(points[0]) {
		t.Fatal("the first point is still remembered after three times as many as are kept")
	}
	if err := validateEd25519PointStrict(points[0]); err != nil || !strictPointRemembered(points[0]) {
		t.Fatalf("a forgotten point: %v, remembered %v", err, strictPointRemembered(points[0]))
	}
}

// Many replicas open at once in one process. With a small memory, so that
// forgetting happens between them, each still gets the verdict of the check.
func TestStrictPointsFromManyAtOnce(t *testing.T) {
	forgetStrictPoints(t, 4)
	type asked struct {
		point []byte
		good  bool
	}
	var all []asked
	for seed := byte(1); seed <= 10; seed++ {
		all = append(all, asked{seededPoint(t, seed), true})
	}
	for _, point := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	} {
		all = append(all, asked{mustHex(t, point), false})
	}
	var wait sync.WaitGroup
	wrong := make(chan string, 8)
	for worker := 0; worker < 8; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for round := 0; round < 6; round++ {
				for i := range all {
					a := all[(i+worker)%len(all)]
					if err := validateEd25519PointStrict(a.point); (err == nil) != a.good {
						select {
						case wrong <- fmt.Sprintf("a point that should pass: %v, got %v", a.good, err):
						default:
						}
						return
					}
				}
			}
		}(worker)
	}
	wait.Wait()
	select {
	case message := <-wrong:
		t.Fatalf("a wrong verdict among many at once: %s", message)
	default:
	}
	if got := strictPointsRemembered(); got > 4 {
		t.Fatalf("%d points are remembered, want 4 at most", got)
	}
}

// Remembering that a key and an R are points says nothing about a signature.
// With both remembered, a changed message, a changed S and another point in
// the place of R are refused as before.
func TestSignatureWithRememberedPoints(t *testing.T) {
	forgetStrictPoints(t, 1<<10)
	key, err := NewEd25519PrivateKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	message := []byte("a turn in a call")
	sig, err := key.SignRaw(message)
	if err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 2; round++ {
		if err := VerifyRaw(pub, message, sig); err != nil {
			t.Fatalf("round %d: the signature was refused: %v", round, err)
		}
	}
	if !strictPointRemembered(pub.Bytes) || !strictPointRemembered(sig[:32]) {
		t.Fatal("the key and the R of a verified signature are not remembered")
	}
	if err := VerifyRaw(pub, []byte("another turn in a call"), sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("a changed message with remembered points: %v", err)
	}
	changed := bytes.Clone(sig)
	changed[40] ^= 1
	if err := VerifyRaw(pub, message, changed); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("a changed S with remembered points: %v", err)
	}
	// Another remembered point where R stands.
	swapped := bytes.Clone(sig)
	copy(swapped[:32], pub.Bytes)
	if err := VerifyRaw(pub, message, swapped); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("a remembered point in the place of R: %v", err)
	}
	// The key of someone else, remembered too.
	other := PublicKey{Alg: AlgEd25519, Bytes: seededPoint(t, 10)}
	if err := other.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRaw(other, message, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("the signature under another remembered key: %v", err)
	}
}

func BenchmarkStrictPoint(b *testing.B) {
	point := seededPoint(b, 7)
	b.Run("checked", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if err := checkEd25519PointStrict(point); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("remembered", func(b *testing.B) {
		forgetStrictPoints(b, 1<<10)
		for i := 0; i < b.N; i++ {
			if err := validateEd25519PointStrict(point); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// What one signature costs a replica that has verified it before: the two
// points are remembered and the signature itself is verified again.
func BenchmarkVerifyRawAgain(b *testing.B) {
	key, err := NewEd25519PrivateKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		b.Fatal(err)
	}
	pub := key.PublicKey()
	message := bytes.Repeat([]byte("a turn in a call "), 16)
	sig, err := key.SignRaw(message)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("points checked", func(b *testing.B) {
		forgetStrictPoints(b, 1<<10)
		for i := 0; i < b.N; i++ {
			strictPoints.Lock()
			clear(strictPoints.passed)
			strictPoints.Unlock()
			if err := VerifyRaw(pub, message, sig); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("points remembered", func(b *testing.B) {
		forgetStrictPoints(b, 1<<10)
		for i := 0; i < b.N; i++ {
			if err := VerifyRaw(pub, message, sig); err != nil {
				b.Fatal(err)
			}
		}
	})
}
