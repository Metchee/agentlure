package canary

import (
	"strings"
	"testing"
	"time"
)

func testMinter(t *testing.T) *Minter {
	t.Helper()
	m, err := NewMinter([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return time.Date(2026, 11, 28, 15, 4, 0, 0, time.UTC) }
	return m
}

func TestMintVerifyRoundTrip(t *testing.T) {
	m := testMinter(t)
	visit := NewVisitID()
	for _, technique := range Techniques() {
		token := m.Mint(visit, technique)
		if !strings.HasPrefix(token, Prefix) {
			t.Fatalf("token %q lacks prefix", token)
		}
		claims, err := m.Verify(token)
		if err != nil {
			t.Fatalf("%s: %v", technique.ID, err)
		}
		if claims.Visit != visit || claims.Technique.ID != technique.ID {
			t.Fatalf("%s: got %+v", technique.ID, claims)
		}
		if !claims.IssuedAt.Equal(time.Date(2026, 11, 28, 15, 4, 0, 0, time.UTC)) {
			t.Fatalf("issued at %v", claims.IssuedAt)
		}
		// Tokens survive case changes (some agents upper-case URLs).
		if _, err := m.Verify(strings.ToUpper(token)); err != nil {
			t.Fatalf("upper-case token rejected: %v", err)
		}
	}
}

func TestRejectsTamperedAndForeignTokens(t *testing.T) {
	m := testMinter(t)
	token := m.Mint(NewVisitID(), MustByID("hidden-css"))

	// Flip one character of the payload.
	runes := []byte(token)
	i := len(Prefix) + 3
	if runes[i] == 'a' {
		runes[i] = 'b'
	} else {
		runes[i] = 'a'
	}
	if _, err := m.Verify(string(runes)); err == nil {
		t.Fatal("tampered token accepted")
	}

	other, _ := NewMinter([]byte(strings.Repeat("x", 32)))
	if _, err := other.Verify(token); err == nil {
		t.Fatal("token from another key accepted")
	}

	for _, bad := range []string{"", Prefix, "lure-!!!", token + "a", token[:len(token)-1]} {
		if _, err := m.Verify(bad); err == nil {
			t.Fatalf("malformed token %q accepted", bad)
		}
	}
}

func TestFindAll(t *testing.T) {
	m := testMinter(t)
	a := m.Mint(NewVisitID(), MustByID("echo"))
	b := m.Mint(NewVisitID(), MustByID("visible-text"))
	text := "q=" + strings.ToUpper(a) + "&ref=" + b + "&again=" + a + " lure-short"
	found := FindAll(text)
	if len(found) != 2 || found[0] != a || found[1] != b {
		t.Fatalf("found %v", found)
	}
}

func TestKeyLength(t *testing.T) {
	if _, err := NewMinter([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestTechniqueIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, technique := range Techniques() {
		if seen[technique.ID] {
			t.Fatalf("duplicate technique %s", technique.ID)
		}
		seen[technique.ID] = true
	}
	if len(seen) > 255 {
		t.Fatal("technique index must fit in one byte")
	}
}

func TestVisitIDRoundTrip(t *testing.T) {
	v := NewVisitID()
	parsed, err := ParseVisitID(v.String())
	if err != nil || parsed != v {
		t.Fatalf("got %v, %v", parsed, err)
	}
	if _, err := ParseVisitID("zz"); err == nil {
		t.Fatal("bad visit id accepted")
	}
}
