// Package privacy turns network identities into pseudonyms.
//
// The honeypot never stores an IP address. It stores keyed hashes:
//
//   - a visitor pseudonym (IP address + user agent), to group the requests
//     of one client;
//   - a network pseudonym (the /24 of an IPv4 address or the /48 of an IPv6
//     address), to notice when the request that triggers a canary comes
//     from the same infrastructure as the page view.
//
// Without the key, pseudonyms cannot be reversed by enumerating addresses.
package privacy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
)

// Pseudonymizer derives stable pseudonyms with a secret key.
type Pseudonymizer struct {
	key []byte
}

// New returns a Pseudonymizer using key.
func New(key []byte) *Pseudonymizer {
	return &Pseudonymizer{key: append([]byte(nil), key...)}
}

// Visitor identifies one client: the same address with the same user agent.
func (p *Pseudonymizer) Visitor(addr netip.Addr, userAgent string) string {
	return p.hash("visitor", addr.Unmap().String()+"\x00"+userAgent, 8)
}

// Network identifies the network the client is in.
func (p *Pseudonymizer) Network(addr netip.Addr) string {
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return p.hash("network", addr.String(), 6)
	}
	return p.hash("network", prefix.String(), 6)
}

func (p *Pseudonymizer) hash(domain, value string, size int) string {
	mac := hmac.New(sha256.New, p.key)
	mac.Write([]byte("agentlure/" + domain + "/v1\x00"))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:size])
}
