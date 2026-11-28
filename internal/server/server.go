// Package server is the honeypot's HTTP layer: the bait site, the canary
// endpoint, the JavaScript beacon, the admin dashboard and the optional
// public statistics page.
package server

import (
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/privacy"
	"github.com/Metchee/agentlure/internal/store"
)

//go:embed web/templates/*.html
var templateFS embed.FS

//go:embed web/static
var staticFS embed.FS

// Config tunes the server.
type Config struct {
	// SiteName is the fictional company shown on the bait site.
	SiteName string
	// PublicURL is the site's external address (https://docs.example.com),
	// used in canary links. Empty means "derive it from the request".
	PublicURL string
	// AdminToken protects /admin. Empty disables the dashboard.
	AdminToken string
	// PublicStats publishes anonymous aggregate statistics at /stats.
	PublicStats bool
	// TrustProxy reads the client address from X-Forwarded-For. Enable it
	// only behind a reverse proxy that sets the header.
	TrustProxy bool
	// RateLimit is the number of requests per minute accepted from one
	// network before answering 429 (and not recording). 0 means 240.
	RateLimit int
	// Demo shows a banner on the dashboard: the data is simulated.
	Demo bool
	// Now is the clock (tests and demo data replace it).
	Now func() time.Time
	// Logger receives operational logs.
	Logger *slog.Logger
}

// Server is an http.Handler.
type Server struct {
	cfg       Config
	store     *store.Store
	minter    *canary.Minter
	pseudo    *privacy.Pseudonymizer
	templates *template.Template
	limiter   *rateLimiter
	handler   http.Handler
	dropped   atomic.Int64
}

// New builds the server.
func New(cfg Config, st *store.Store, minter *canary.Minter, pseudo *privacy.Pseudonymizer) (*Server, error) {
	if cfg.SiteName == "" {
		cfg.SiteName = "Acme Orbit"
	}
	if cfg.RateLimit <= 0 {
		cfg.RateLimit = 240
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")

	templates, err := template.New("").Funcs(templateFuncs).ParseFS(templateFS, "web/templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		minter:    minter,
		pseudo:    pseudo,
		templates: templates,
		limiter:   newRateLimiter(cfg.RateLimit, time.Minute, cfg.Now),
	}
	s.handler = s.routes()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// Dropped is the number of requests refused by the rate limiter or the log limit.
func (s *Server) Dropped() int64 {
	return s.dropped.Load()
}

func (s *Server) routes() http.Handler {
	bait := http.NewServeMux()
	bait.HandleFunc("GET /{$}", s.page("home", "Home"))
	bait.HandleFunc("GET /docs", s.page("docs", "API documentation"))
	bait.HandleFunc("GET /pricing", s.page("pricing", "Pricing"))
	bait.HandleFunc("GET /blog/pipeline-observability-2026", s.page("blog", "Pipeline observability in 2026"))
	bait.HandleFunc("GET /contact", s.page("contact", "Contact"))
	bait.HandleFunc("POST /contact", s.contact)
	bait.HandleFunc("GET /llms.txt", s.llmsTxt)
	bait.HandleFunc("GET /robots.txt", s.robotsTxt)
	bait.HandleFunc("GET /sitemap.xml", s.sitemap)
	bait.HandleFunc("GET /api/v1/status", s.apiStatus)
	bait.HandleFunc("GET /api/v1/pipelines", s.apiPipelines)
	bait.HandleFunc("GET /c/{token}", s.canaryHit)
	bait.HandleFunc("GET /internal/", s.honeylink)
	bait.HandleFunc("POST /b", s.beacon)

	static, _ := fs.Sub(staticFS, "web/static")
	bait.Handle("GET /static/", http.StripPrefix("/static/", cacheFor(time.Hour, http.FileServerFS(static))))
	bait.HandleFunc("/", s.notFound)

	baitChain := s.recover(securityHeaders(s.identify(s.rateLimit(s.scanEcho(s.record(bait))))))

	root := http.NewServeMux()
	root.Handle("/admin", s.recover(adminHeaders(s.requireAdmin(http.HandlerFunc(s.dashboard)))))
	root.Handle("/admin/", s.recover(adminHeaders(s.requireAdmin(s.adminRoutes()))))
	root.Handle("/stats", s.recover(adminHeaders(http.HandlerFunc(s.publicStats))))
	root.Handle("/stats.json", s.recover(adminHeaders(http.HandlerFunc(s.publicStatsJSON))))
	root.Handle("/", baitChain)
	return root
}

func (s *Server) adminRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/{$}", s.dashboard)
	mux.HandleFunc("GET /admin/visitors", s.visitorList)
	mux.HandleFunc("GET /admin/visitors/{id}", s.visitorDetail)
	mux.HandleFunc("GET /admin/api/report", s.reportJSON)
	mux.HandleFunc("GET /admin/export.jsonl", s.export)
	return mux
}

func cacheFor(d time.Duration, next http.Handler) http.Handler {
	value := "public, max-age=" + itoa(int(d.Seconds()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", value)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		s.cfg.Logger.Error("render", "template", name, "err", err)
	}
}
