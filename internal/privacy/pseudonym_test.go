package privacy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPseudonyms(t *testing.T) {
	p := New([]byte(strings.Repeat("s", 32)))
	a := netip.MustParseAddr("203.0.113.7")
	b := netip.MustParseAddr("203.0.113.200")
	c := netip.MustParseAddr("198.51.100.1")

	first, second := p.Visitor(a, "UA"), New([]byte(strings.Repeat("s", 32))).Visitor(a, "UA")
	if first != second {
		t.Fatal("visitor pseudonym is not stable across instances with the same key")
	}
	if p.Visitor(a, "UA") == p.Visitor(a, "other UA") || p.Visitor(a, "UA") == p.Visitor(b, "UA") {
		t.Fatal("different visitors share a pseudonym")
	}
	if p.Network(a) != p.Network(b) {
		t.Fatal("same /24 should share a network pseudonym")
	}
	if p.Network(a) == p.Network(c) {
		t.Fatal("different networks share a pseudonym")
	}
	// IPv4-mapped IPv6 is the same client.
	if p.Visitor(netip.MustParseAddr("::ffff:203.0.113.7"), "UA") != p.Visitor(a, "UA") {
		t.Fatal("mapped address not unmapped")
	}
	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:ffff::9")
	if p.Network(v6a) != p.Network(v6b) {
		t.Fatal("same /48 should share a network pseudonym")
	}
	other := New([]byte(strings.Repeat("o", 32)))
	if other.Visitor(a, "UA") == p.Visitor(a, "UA") {
		t.Fatal("pseudonyms must depend on the key")
	}
	if strings.Contains(p.Visitor(a, "UA"), "203") {
		t.Fatal("pseudonym leaks the address")
	}
}
