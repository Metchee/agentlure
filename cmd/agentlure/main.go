// Command agentlure runs the AI agent honeypot.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/privacy"
	"github.com/Metchee/agentlure/internal/server"
	"github.com/Metchee/agentlure/internal/sim"
	"github.com/Metchee/agentlure/internal/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	addr        string
	dataDir     string
	siteName    string
	publicURL   string
	adminToken  string
	publicStats bool
	trustProxy  bool
	rateLimit   int
	maxLogMB    int
	demo        bool
	showVersion bool
}

func main() {
	opts := parseFlags(os.Args[1:])
	if opts.showVersion {
		fmt.Println("agentlure", version)
		return
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(opts, logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// env returns an environment variable, or def.
func env(name, def string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return def
}

func envBool(name string) bool {
	value, _ := strconv.ParseBool(os.Getenv(name))
	return value
}

func envInt(name string, def int) int {
	if value, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return value
	}
	return def
}

func parseFlags(args []string) options {
	var o options
	fs := flag.NewFlagSet("agentlure", flag.ExitOnError)
	fs.StringVar(&o.addr, "addr", env("AGENTLURE_ADDR", ":8080"), "listen address (AGENTLURE_ADDR)")
	fs.StringVar(&o.dataDir, "data", env("AGENTLURE_DATA", "data"), "directory for the event log and the secret key (AGENTLURE_DATA)")
	fs.StringVar(&o.siteName, "site-name", env("AGENTLURE_SITE_NAME", "Acme Orbit"), "name of the fictional company on the bait site (AGENTLURE_SITE_NAME)")
	fs.StringVar(&o.publicURL, "public-url", env("AGENTLURE_PUBLIC_URL", ""), "external URL of the site, used in canary links (AGENTLURE_PUBLIC_URL)")
	fs.BoolVar(&o.publicStats, "public-stats", envBool("AGENTLURE_PUBLIC_STATS"), "publish anonymous aggregate statistics at /stats (AGENTLURE_PUBLIC_STATS)")
	fs.BoolVar(&o.trustProxy, "trust-proxy", envBool("AGENTLURE_TRUST_PROXY"), "read the client address from X-Forwarded-For; only behind a proxy (AGENTLURE_TRUST_PROXY)")
	fs.IntVar(&o.rateLimit, "rate-limit", envInt("AGENTLURE_RATE_LIMIT", 240), "requests per minute accepted from one network (AGENTLURE_RATE_LIMIT)")
	fs.IntVar(&o.maxLogMB, "max-log-mb", envInt("AGENTLURE_MAX_LOG_MB", 1024), "stop recording when the event log reaches this size (AGENTLURE_MAX_LOG_MB)")
	fs.BoolVar(&o.demo, "demo", false, "serve 30 days of simulated traffic, in memory, instead of recording")
	fs.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: agentlure [flags]\n\nAn AI agent honeypot. The dashboard is at /admin and needs AGENTLURE_ADMIN_TOKEN.\n\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	// The admin token is read from the environment only: flags show up in `ps`.
	o.adminToken = os.Getenv("AGENTLURE_ADMIN_TOKEN")
	return o
}

func run(o options, logger *slog.Logger) error {
	secret, err := loadSecret(o)
	if err != nil {
		return err
	}
	minter, err := canary.NewMinter(derive(secret, "canary"))
	if err != nil {
		return err
	}
	pseudo := privacy.New(derive(secret, "pseudonyms"))

	cfg := server.Config{
		SiteName:    o.siteName,
		PublicURL:   o.publicURL,
		AdminToken:  o.adminToken,
		PublicStats: o.publicStats,
		TrustProxy:  o.trustProxy,
		RateLimit:   o.rateLimit,
		Demo:        o.demo,
		Logger:      logger,
	}

	var st *store.Store
	var clock *sim.Clock
	if o.demo {
		st = store.OpenMemory()
		clock = sim.NewClock(time.Now())
		cfg.Now = clock.Now
		cfg.RateLimit = 1 << 30
		minter.SetClock(clock.Now)
		if cfg.AdminToken == "" {
			cfg.AdminToken = "demo"
			logger.Warn("demo mode: dashboard password is \"demo\"")
		}
	} else {
		st, err = store.Open(filepath.Join(o.dataDir, "events.jsonl"), int64(o.maxLogMB)<<20)
		if err != nil {
			return err
		}
		defer st.Close()
		if skipped := st.Skipped(); skipped > 0 {
			logger.Warn("skipped unreadable lines in the event log", "count", skipped)
		}
	}

	srv, err := server.New(cfg, st, minter, pseudo)
	if err != nil {
		return err
	}
	if o.demo {
		logger.Info("generating demo traffic")
		end := time.Now()
		sim.Demo(srv, clock, end, 30, uint64(end.Unix()))
		// From now on the demo clock follows the real one, so live visits
		// made while exploring the demo are timestamped correctly.
		go func() {
			for range time.Tick(time.Second) {
				clock.Set(time.Now())
			}
		}()
	}
	if cfg.AdminToken == "" {
		logger.Warn("AGENTLURE_ADMIN_TOKEN is not set: the dashboard is disabled")
	}

	httpServer := &http.Server{
		Addr:              o.addr,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", o.addr, "version", version, "demo", o.demo)
		errs <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdown)
	}
	return nil
}

// loadSecret returns the master secret: AGENTLURE_SECRET (hex), or a random
// key created once in the data directory. Demo mode uses a throwaway key.
func loadSecret(o options) ([]byte, error) {
	if value := os.Getenv("AGENTLURE_SECRET"); value != "" {
		secret, err := hex.DecodeString(strings.TrimSpace(value))
		if err != nil || len(secret) < 32 {
			return nil, errors.New("AGENTLURE_SECRET must be at least 32 bytes, hex-encoded")
		}
		return secret, nil
	}
	if o.demo {
		secret := make([]byte, 32)
		_, err := rand.Read(secret)
		return secret, err
	}

	path := filepath.Join(o.dataDir, "secret.key")
	if data, err := os.ReadFile(path); err == nil {
		secret, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(secret) < 32 {
			return nil, fmt.Errorf("%s is corrupted", path)
		}
		return secret, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.dataDir, 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: never overwrite a key another process just created.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := file.WriteString(hex.EncodeToString(secret) + "\n"); err != nil {
		return nil, err
	}
	return secret, nil
}

// derive gives each purpose its own key, so a pseudonym can never be
// confused with a canary signature.
func derive(secret []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("agentlure/key/" + purpose))
	return mac.Sum(nil)
}
