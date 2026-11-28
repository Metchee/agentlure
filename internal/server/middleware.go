package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/store"
)

type contextKey struct{}

// requestState travels with a bait request through the middleware chain.
type requestState struct {
	addr    netip.Addr
	visitor string
	network string
	// Set by handlers that serve canaries.
	visit  string
	served []string
	// skip suppresses the request event (the beacon records its own event).
	skip bool
}

func state(r *http.Request) *requestState {
	if st, ok := r.Context().Value(contextKey{}).(*requestState); ok {
		return st
	}
	return &requestState{}
}

// served records that a response carried canaries for a page view.
func served(r *http.Request, visit canary.VisitID, techniques []string) {
	st := state(r)
	st.visit = visit.String()
	st.served = techniques
}

func (s *Server) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.cfg.Logger.Error("panic", "path", r.URL.Path, "value", v)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Content-Security-Policy of the bait site: its only script is the beacon.
const baitCSP = "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// Content-Security-Policy of the dashboard: no script at all. Inline style
// attributes carry chart colours; every value in them is produced by the
// server and escaped by html/template.
const adminCSP = "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

func securityHeaders(next http.Handler) http.Handler { return withHeaders(baitCSP, next) }

func adminHeaders(next http.Handler) http.Handler { return withHeaders(adminCSP, next) }

func withHeaders(csp string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// identify computes the client's pseudonyms. The address itself never
// leaves this function.
func (s *Server) identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := clientAddr(r, s.cfg.TrustProxy)
		st := &requestState{
			addr:    addr,
			visitor: s.pseudo.Visitor(addr, r.UserAgent()),
			network: s.pseudo.Network(addr),
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, st)))
	})
}

func clientAddr(r *http.Request, trustProxy bool) netip.Addr {
	if trustProxy {
		// The right-most address is the one our proxy saw.
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			parts := strings.Split(forwarded, ",")
			if addr, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return addr
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr
	}
	return netip.IPv4Unspecified()
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(state(r).network) {
			s.dropped.Add(1)
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// scanEcho looks for canary tokens repeated in a request's address or
// referrer: the "reference code" instruction asks agents to do exactly that.
func (s *Server) scanEcho(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var places []string
		if !strings.HasPrefix(r.URL.Path, "/c/") {
			places = append(places, r.URL.Path, r.URL.RawQuery)
		}
		if referer := r.Referer(); !strings.Contains(referer, "/c/"+canary.Prefix) {
			places = append(places, referer)
		}
		s.recordEchoes(r, strings.Join(places, " "))
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recordEchoes(r *http.Request, text string) {
	for _, token := range canary.FindAll(text) {
		s.recordCanary(r, token, "echo")
	}
}

// recordCanary stores a hit if the token is genuine. It reports whether it was.
func (s *Server) recordCanary(r *http.Request, token, via string) bool {
	claims, err := s.minter.Verify(token)
	if err != nil {
		return false
	}
	st := state(r)
	now := s.cfg.Now()
	hit := &store.CanaryHit{Technique: claims.Technique.ID, Visit: claims.Visit.String(), Via: via}
	if view, ok := s.store.PageView(hit.Visit); ok {
		hit.OriginVisitor, hit.OriginNetwork = view.Visitor, view.Network
		hit.DelayMS = now.Sub(view.Time).Milliseconds()
	} else {
		hit.DelayMS = now.Sub(claims.IssuedAt).Milliseconds()
	}
	s.append(store.Event{
		Time: now, Kind: store.KindCanary, Visitor: st.visitor, Network: st.network,
		Method: r.Method, Path: truncate(r.URL.Path, 256), UserAgent: truncate(r.UserAgent(), 400),
		Canary: hit,
	})
	return true
}

// statusRecorder captures the status code written by a handler.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// record stores one event per bait request, after the handler ran.
func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		st := state(r)
		if st.skip {
			return
		}
		s.append(store.Event{
			Time:      s.cfg.Now(),
			Kind:      store.KindRequest,
			Visitor:   st.visitor,
			Network:   st.network,
			Method:    r.Method,
			Path:      truncate(r.URL.Path, 256),
			Status:    rec.status,
			UserAgent: truncate(r.UserAgent(), 400),
			Accept:    truncate(r.Header.Get("Accept"), 200),
			Referer:   truncate(r.Referer(), 300),
			Visit:     st.visit,
			Served:    st.served,
		})
	})
}

func (s *Server) append(event store.Event) {
	if err := s.store.Append(event); err != nil {
		if errors.Is(err, store.ErrFull) {
			s.dropped.Add(1)
			return
		}
		s.cfg.Logger.Error("store", "err", err)
	}
}

// requireAdmin accepts the admin token as a Bearer token or as the password
// of HTTP basic authentication (so a browser can log in).
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	expected := sha256.Sum256([]byte(s.cfg.AdminToken))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AdminToken == "" {
			http.NotFound(w, r)
			return
		}
		var given string
		if _, password, ok := r.BasicAuth(); ok {
			given = password
		} else if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			given = bearer
		}
		got := sha256.Sum256([]byte(given))
		if given == "" || subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="agentlure", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// rateLimiter is a fixed-window counter per key.
type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	now     func() time.Time
	windows map[string]*window
	swept   time.Time
}

type window struct {
	start time.Time
	count int
}

func newRateLimiter(limit int, w time.Duration, now func() time.Time) *rateLimiter {
	return &rateLimiter{limit: limit, window: w, now: now, windows: make(map[string]*window)}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.swept) > l.window {
		for k, w := range l.windows {
			if now.Sub(w.start) > l.window {
				delete(l.windows, k)
			}
		}
		l.swept = now
	}
	w, ok := l.windows[key]
	if !ok || now.Sub(w.start) > l.window {
		l.windows[key] = &window{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= l.limit
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

func itoa(n int) string { return strconv.Itoa(n) }
