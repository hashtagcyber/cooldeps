// Package config loads runtime configuration from environment variables, the
// platform's conventional knob mechanism for these services. Malformed values
// are reported as errors rather than silently falling back to defaults, and the
// assembled Config is validated — mirroring the strict policy loader so a
// fat-fingered deploy fails fast instead of running with a surprise default.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration (NOT the gate policy — that's policy.yaml).
type Config struct {
	Addr         string // listen address, e.g. ":8080"
	NPMUpstream  string
	PyPIUpstream string
	GoUpstream   string
	DataDir      string
	PolicyPath   string

	CacheArtifacts   bool
	ArtifactDir      string
	ArtifactMaxBytes int64

	PublicURL string // optional override for rewritten tarball URLs

	StatusEnabled bool // expose the /status endpoint (off by default => 404)

	VulnTTL             time.Duration
	MetaNotFoundRefresh time.Duration // re-query deps.dev for a cached "unknown age" version after this
	MetaTTL             time.Duration // re-fetch found metadata (license drift) after this; 0 => never
	FetchConcurrency    int

	LogLevel string
}

// Load reads configuration from the environment with sane defaults matching the
// MVP deployment (k8s manifest env vars). A malformed value (e.g.
// FETCH_CONCURRENCY=abc) is collected as an error rather than silently ignored,
// and the assembled config is run through Validate. The returned Config is still
// populated on error so callers can log it, but it must not be used to serve.
func Load() (Config, error) {
	l := &loader{}
	c := Config{
		Addr:                envStr("ADDR", ":8080"),
		NPMUpstream:         envStr("NPM_UPSTREAM", "https://registry.npmjs.org"),
		PyPIUpstream:        envStr("PYPI_UPSTREAM", "https://pypi.org"),
		GoUpstream:          envStr("GO_UPSTREAM", "https://proxy.golang.org"),
		DataDir:             envStr("DATA_DIR", "/data"),
		PolicyPath:          envStr("POLICY_PATH", ""),
		CacheArtifacts:      l.boolean("CACHE_ARTIFACTS", true),
		ArtifactDir:         envStr("ARTIFACT_DIR", ""),
		ArtifactMaxBytes:    l.bytes("ARTIFACT_MAX_BYTES", 40<<30), // 40 GiB default
		PublicURL:           envStr("COOLDEPS_PUBLIC_URL", ""),
		StatusEnabled:       l.boolean("STATUS_ENABLED", false),
		VulnTTL:             l.duration("VULN_TTL", 6*time.Hour),
		MetaNotFoundRefresh: l.duration("META_NOTFOUND_REFRESH", 30*time.Minute),
		MetaTTL:             l.duration("META_TTL", 0), // 0 => found metadata kept forever
		FetchConcurrency:    int(l.integer("FETCH_CONCURRENCY", 8)),
		LogLevel:            envStr("LOG_LEVEL", "info"),
	}
	if c.ArtifactDir == "" {
		c.ArtifactDir = strings.TrimRight(c.DataDir, "/") + "/artifacts"
	}
	if c.PolicyPath == "" {
		// Look for a policy next to the data dir; absent => baked-in defaults.
		def := strings.TrimRight(c.DataDir, "/") + "/policy.yaml"
		if _, err := os.Stat(def); err == nil {
			c.PolicyPath = def
		}
	}
	if len(l.errs) > 0 {
		return c, fmt.Errorf("config: malformed environment: %w", errors.Join(l.errs...))
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// Validate catches semantically-bad configuration (a parseable value that is
// nonetheless unusable) before the server starts.
func (c Config) Validate() error {
	var errs []error

	if _, port, err := net.SplitHostPort(c.Addr); err != nil {
		errs = append(errs, fmt.Errorf("ADDR %q is not a valid listen address (want host:port, e.g. :8080)", c.Addr))
	} else if port == "" {
		errs = append(errs, fmt.Errorf("ADDR %q has no port", c.Addr))
	}

	for _, u := range []struct{ key, val string }{
		{"NPM_UPSTREAM", c.NPMUpstream},
		{"PYPI_UPSTREAM", c.PyPIUpstream},
		{"GO_UPSTREAM", c.GoUpstream},
	} {
		if err := validateUpstream(u.val); err != nil {
			errs = append(errs, fmt.Errorf("%s %q: %w", u.key, u.val, err))
		}
	}
	if c.PublicURL != "" {
		if err := validateUpstream(c.PublicURL); err != nil {
			errs = append(errs, fmt.Errorf("COOLDEPS_PUBLIC_URL %q: %w", c.PublicURL, err))
		}
	}

	if c.FetchConcurrency < 1 {
		errs = append(errs, fmt.Errorf("FETCH_CONCURRENCY must be >= 1, got %d", c.FetchConcurrency))
	}
	if c.CacheArtifacts && c.ArtifactMaxBytes < 1 {
		errs = append(errs, fmt.Errorf("ARTIFACT_MAX_BYTES must be >= 1 when CACHE_ARTIFACTS is on, got %d", c.ArtifactMaxBytes))
	}
	if c.VulnTTL < 0 {
		errs = append(errs, fmt.Errorf("VULN_TTL must be >= 0, got %s", c.VulnTTL))
	}
	if c.MetaNotFoundRefresh < 0 {
		errs = append(errs, fmt.Errorf("META_NOTFOUND_REFRESH must be >= 0, got %s", c.MetaNotFoundRefresh))
	}
	if c.MetaTTL < 0 {
		errs = append(errs, fmt.Errorf("META_TTL must be >= 0, got %s", c.MetaTTL))
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("LOG_LEVEL %q is not one of debug|info|warn|error", c.LogLevel))
	}

	if len(errs) > 0 {
		return fmt.Errorf("config: invalid: %w", errors.Join(errs...))
	}
	return nil
}

// validateUpstream requires an absolute http/https URL with a host.
func validateUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("missing host")
	}
	return nil
}

// DBPath returns the bbolt database path inside the data dir.
func (c Config) DBPath() string {
	return strings.TrimRight(c.DataDir, "/") + "/cooldeps.db"
}

// loader accumulates parse errors so Load can report every bad value at once.
type loader struct{ errs []error }

func envStr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (l *loader) boolean(k string, def bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q: want a boolean (true/false/1/0)", k, v))
		return def
	}
	return b
}

func (l *loader) integer(k string, def int64) int64 {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q: want an integer", k, v))
		return def
	}
	return n
}

func (l *loader) duration(k string, def time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q: want a duration (e.g. 6h, 30m, 90s)", k, v))
		return def
	}
	return d
}

// bytes parses a size with optional unit suffix (KB/MB/GB/KiB/MiB/GiB), or a
// raw byte count.
func (l *loader) bytes(k string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	mult := int64(1)
	upper := strings.ToUpper(v)
	for suffix, m := range map[string]int64{
		"KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40,
		"KB": 1000, "MB": 1000 * 1000, "GB": 1000 * 1000 * 1000, "TB": 1000 * 1000 * 1000 * 1000,
	} {
		if strings.HasSuffix(upper, suffix) {
			mult = m
			v = strings.TrimSpace(upper[:len(upper)-len(suffix)])
			break
		}
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s: %q is not a valid size (e.g. 40GiB, 500MB, or a byte count)", k, os.Getenv(k)))
		return def
	}
	return int64(n * float64(mult))
}
