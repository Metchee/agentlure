// Package store keeps the honeypot's events in an append-only JSON Lines
// file, with an in-memory copy for analysis.
//
// One event per line makes the data trivial to inspect (`jq`), to export and
// to analyse elsewhere, and a crash can at worst truncate the last line,
// which is skipped on the next start.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Kind of event.
type Kind string

const (
	// KindRequest is an HTTP request to the bait site.
	KindRequest Kind = "request"
	// KindCanary is a canary token coming back.
	KindCanary Kind = "canary"
	// KindBeacon is the report of the page's JavaScript beacon.
	KindBeacon Kind = "beacon"
)

// Event is one line of the log.
type Event struct {
	Time    time.Time `json:"time"`
	Kind    Kind      `json:"kind"`
	Visitor string    `json:"visitor"`
	Network string    `json:"network"`

	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Status    int    `json:"status,omitempty"`
	UserAgent string `json:"ua,omitempty"`
	Accept    string `json:"accept,omitempty"`
	Referer   string `json:"referer,omitempty"`

	// Visit is the page view minted for this response, when the response
	// carried canaries; Served lists their techniques.
	Visit  string   `json:"visit,omitempty"`
	Served []string `json:"served,omitempty"`

	Canary *CanaryHit `json:"canary,omitempty"`
	Beacon *Beacon    `json:"beacon,omitempty"`
}

// CanaryHit records a valid token coming back.
type CanaryHit struct {
	Technique string `json:"technique"`
	// Visit is the page view the token was minted for.
	Visit string `json:"visit"`
	// Via is "fetch" (the canary URL was opened) or "echo" (the token was
	// repeated inside another request).
	Via string `json:"via"`
	// OriginVisitor and OriginNetwork identify who received the page.
	OriginVisitor string `json:"origin_visitor,omitempty"`
	OriginNetwork string `json:"origin_network,omitempty"`
	// DelayMS is the time between the page view and the hit.
	DelayMS int64 `json:"delay_ms"`
}

// Beacon is what the page's script reports about the browser.
type Beacon struct {
	Visit     string `json:"visit,omitempty"`
	Webdriver bool   `json:"webdriver"`
	Languages int    `json:"languages"`
	Plugins   int    `json:"plugins"`
	ScreenW   int    `json:"screen_w"`
	ScreenH   int    `json:"screen_h"`
	Touch     bool   `json:"touch"`
	Timezone  string `json:"timezone,omitempty"`
}

// PageView is what is remembered about a page view, to attribute canaries.
type PageView struct {
	Visitor string
	Network string
	Path    string
	Time    time.Time
}

// ErrFull is returned when the log reached its configured size limit.
var ErrFull = errors.New("store: log size limit reached")

// maxLine bounds one stored event; longer lines are skipped when loading.
const maxLine = 64 * 1024

// Store is safe for concurrent use.
type Store struct {
	mu       sync.RWMutex
	file     *os.File
	size     int64
	maxBytes int64
	events   []Event
	views    map[string]PageView
	skipped  int
}

// Open loads the log at path, creating it if needed. maxBytes <= 0 means no
// limit.
func Open(path string, maxBytes int64) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	s := &Store{file: file, maxBytes: maxBytes, views: make(map[string]PageView)}
	if err := s.load(file); err != nil {
		file.Close()
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	s.size = info.Size()
	return s, nil
}

// OpenMemory returns a store that keeps events in memory only (tests, demo).
func OpenMemory() *Store {
	return &Store{views: make(map[string]PageView)}
}

func (s *Store) load(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLine)
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			s.skipped++
			continue
		}
		s.remember(event)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return fmt.Errorf("store: reading log: %w", err)
	}
	return nil
}

// Append writes an event to the log and keeps it in memory.
func (s *Store) Append(event Event) error {
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		if s.maxBytes > 0 && s.size+int64(len(line)) > s.maxBytes {
			return ErrFull
		}
		n, err := s.file.Write(line)
		s.size += int64(n)
		if err != nil {
			return err
		}
	}
	s.remember(event)
	return nil
}

func (s *Store) remember(event Event) {
	s.events = append(s.events, event)
	if event.Visit != "" && event.Kind == KindRequest {
		s.views[event.Visit] = PageView{
			Visitor: event.Visitor,
			Network: event.Network,
			Path:    event.Path,
			Time:    event.Time,
		}
	}
}

// PageView returns the page view a canary was minted for.
func (s *Store) PageView(visit string) (PageView, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	view, ok := s.views[visit]
	return view, ok
}

// Events returns a copy of every event, oldest first.
func (s *Store) Events() []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Event(nil), s.events...)
}

// Skipped is the number of unreadable lines found when loading.
func (s *Store) Skipped() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.skipped
}

// Export writes every event as JSON Lines.
func (s *Store) Export(w io.Writer) error {
	encoder := json.NewEncoder(w)
	for _, event := range s.Events() {
		if err := encoder.Encode(event); err != nil {
			return err
		}
	}
	return nil
}

// Close flushes and closes the log.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Sync()
	if closeErr := s.file.Close(); err == nil {
		err = closeErr
	}
	s.file = nil
	return err
}
