package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	page := Event{Time: now, Kind: KindRequest, Visitor: "v1", Network: "n1", Path: "/", Visit: "abc", Served: []string{"hidden-css"}}
	hit := Event{Time: now.Add(time.Second), Kind: KindCanary, Visitor: "v2", Canary: &CanaryHit{Technique: "hidden-css", Visit: "abc", Via: "fetch"}}
	for _, e := range []Event{page, hit} {
		if err := s.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash in the middle of a write.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"time":"2026-11-28T12:00:02Z","kind":"requ`)
	f.Close()

	reopened, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	events := reopened.Events()
	if len(events) != 2 || events[1].Canary.Technique != "hidden-css" {
		t.Fatalf("got %+v", events)
	}
	if reopened.Skipped() != 1 {
		t.Fatalf("skipped %d", reopened.Skipped())
	}
	view, ok := reopened.PageView("abc")
	if !ok || view.Visitor != "v1" || view.Path != "/" {
		t.Fatalf("page view %+v %v", view, ok)
	}
}

func TestSizeLimit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "e.jsonl"), 200)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	event := Event{Kind: KindRequest, Visitor: strings.Repeat("v", 50)}
	if err := s.Append(event); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(event); !errors.Is(err, ErrFull) {
		t.Fatalf("expected ErrFull, got %v", err)
	}
}

func TestExport(t *testing.T) {
	s := OpenMemory()
	s.Append(Event{Kind: KindBeacon, Visitor: "v", Beacon: &Beacon{Webdriver: true}})
	var out bytes.Buffer
	if err := s.Export(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"webdriver":true`) || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("export: %s", out.String())
	}
}
