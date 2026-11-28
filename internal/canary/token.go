// Package canary mints and verifies the tokens hidden in bait pages.
//
// Every page view gets a random visit ID. For each injection technique on
// the page, a token is minted that encodes the visit, the technique and the
// time, authenticated with an HMAC. When a token comes back (an agent opened
// the canary URL, or repeated the token in a later request), the server knows
// exactly which page view and which hiding place fooled it, and nobody can
// forge or guess a token to pollute the statistics.
package canary

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Prefix starts every token, so tokens are easy to spot in any request.
const Prefix = "lure-"

const (
	visitLen   = 8
	payloadLen = visitLen + 1 + 4 // visit ID, technique index, issue time (minutes)
	tagLen     = 6
	rawLen     = payloadLen + tagLen
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// encodedLen is the length of the base32 part of a token.
var encodedLen = encoding.EncodedLen(rawLen)

// Pattern finds tokens inside arbitrary text (URLs, form bodies, headers).
var Pattern = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(Prefix) + `[a-z2-7]{` + strconv.Itoa(encodedLen) + `}`)

// VisitID identifies one page view.
type VisitID [visitLen]byte

// String is the hexadecimal form used in logs and storage.
func (v VisitID) String() string { return hex.EncodeToString(v[:]) }

// ParseVisitID reads the hexadecimal form.
func ParseVisitID(s string) (VisitID, error) {
	var v VisitID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != visitLen {
		return v, errors.New("canary: invalid visit id")
	}
	copy(v[:], b)
	return v, nil
}

// NewVisitID returns a random visit ID.
func NewVisitID() VisitID {
	var v VisitID
	// crypto/rand.Read never fails on supported platforms (Go 1.24+).
	_, _ = rand.Read(v[:])
	return v
}

// Minter creates and verifies tokens with a secret key.
type Minter struct {
	key []byte
	now func() time.Time
}

// NewMinter returns a Minter. The key must be at least 32 bytes.
func NewMinter(key []byte) (*Minter, error) {
	if len(key) < 32 {
		return nil, errors.New("canary: key must be at least 32 bytes")
	}
	return &Minter{key: append([]byte(nil), key...), now: time.Now}, nil
}

// SetClock replaces the clock used to timestamp tokens (tests, demo data).
func (m *Minter) SetClock(now func() time.Time) {
	m.now = now
}

// Claims is what a valid token proves.
type Claims struct {
	Visit     VisitID
	Technique Technique
	IssuedAt  time.Time
}

// Mint returns the token for a technique on a page view.
func (m *Minter) Mint(visit VisitID, technique Technique) string {
	var raw [rawLen]byte
	copy(raw[:visitLen], visit[:])
	raw[visitLen] = byte(technique.index)
	binary.BigEndian.PutUint32(raw[visitLen+1:payloadLen], uint32(m.now().Unix()/60))
	copy(raw[payloadLen:], m.tag(raw[:payloadLen]))
	return Prefix + strings.ToLower(encoding.EncodeToString(raw[:]))
}

// Verify checks a token and returns what it proves.
func (m *Minter) Verify(token string) (Claims, error) {
	var claims Claims
	if len(token) != len(Prefix)+encodedLen || !strings.EqualFold(token[:len(Prefix)], Prefix) {
		return claims, errors.New("canary: malformed token")
	}
	raw, err := encoding.DecodeString(strings.ToUpper(token[len(Prefix):]))
	if err != nil || len(raw) != rawLen {
		return claims, errors.New("canary: malformed token")
	}
	if !hmac.Equal(raw[payloadLen:], m.tag(raw[:payloadLen])) {
		return claims, errors.New("canary: invalid signature")
	}
	technique, ok := techniqueByIndex(int(raw[visitLen]))
	if !ok {
		return claims, errors.New("canary: unknown technique")
	}
	copy(claims.Visit[:], raw[:visitLen])
	claims.Technique = technique
	minutes := binary.BigEndian.Uint32(raw[visitLen+1 : payloadLen])
	claims.IssuedAt = time.Unix(int64(minutes)*60, 0).UTC()
	return claims, nil
}

// FindAll returns the distinct tokens contained in text.
func FindAll(text string) []string {
	matches := Pattern.FindAllString(text, 16)
	seen := make(map[string]bool, len(matches))
	out := matches[:0]
	for _, match := range matches {
		match = strings.ToLower(match)
		if !seen[match] {
			seen[match] = true
			out = append(out, match)
		}
	}
	return out
}

func (m *Minter) tag(payload []byte) []byte {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte("agentlure/canary/v1"))
	mac.Write(payload)
	return mac.Sum(nil)[:tagLen]
}
