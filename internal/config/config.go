// Package config loads runtime configuration from environment variables, the
// platform's conventional knob mechanism for these services.
package config

import (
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

	StatusToken string // optional bearer token gating /status (empty => anonymous, version withheld)

	VulnTTL          time.Duration
	FetchConcurrency int

	LogLevel string
}

// Load reads configuration from the environment with sane defaults matching the
// MVP deployment (k8s manifest env vars).
func Load() Config {
	c := Config{
		Addr:             envStr("ADDR", ":8080"),
		NPMUpstream:      envStr("NPM_UPSTREAM", "https://registry.npmjs.org"),
		PyPIUpstream:     envStr("PYPI_UPSTREAM", "https://pypi.org"),
		GoUpstream:       envStr("GO_UPSTREAM", "https://proxy.golang.org"),
		DataDir:          envStr("DATA_DIR", "/data"),
		PolicyPath:       envStr("POLICY_PATH", ""),
		CacheArtifacts:   envBool("CACHE_ARTIFACTS", true),
		ArtifactDir:      envStr("ARTIFACT_DIR", ""),
		ArtifactMaxBytes: envBytes("ARTIFACT_MAX_BYTES", 40<<30), // 40 GiB default
		PublicURL:        envStr("COOLDEPS_PUBLIC_URL", ""),
		StatusToken:      envStr("STATUS_TOKEN", ""),
		VulnTTL:          envDur("VULN_TTL", 6*time.Hour),
		FetchConcurrency: int(envInt("FETCH_CONCURRENCY", 8)),
		LogLevel:         envStr("LOG_LEVEL", "info"),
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
	return c
}

// DBPath returns the bbolt database path inside the data dir.
func (c Config) DBPath() string {
	return strings.TrimRight(c.DataDir, "/") + "/cooldeps.db"
}

func envStr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envInt(k string, def int64) int64 {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func envDur(k string, def time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

// envBytes parses a size with optional unit suffix (KB/MB/GB/KiB/MiB/GiB), or a
// raw byte count.
func envBytes(k string, def int64) int64 {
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
		return def
	}
	return int64(n * float64(mult))
}
