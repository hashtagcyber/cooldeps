package config

import (
	"strings"
	"testing"
	"time"
)

// allKeys are every env var Load reads; tests clear them so a dirty ambient
// environment can't leak into a "defaults" assertion.
var allKeys = []string{
	"ADDR", "NPM_UPSTREAM", "PYPI_UPSTREAM", "GO_UPSTREAM", "DATA_DIR",
	"POLICY_PATH", "CACHE_ARTIFACTS", "ARTIFACT_DIR", "ARTIFACT_MAX_BYTES",
	"COOLDEPS_PUBLIC_URL", "STATUS_ENABLED", "VULN_TTL", "META_NOTFOUND_REFRESH",
	"META_TTL", "FETCH_CONCURRENCY", "LOG_LEVEL",
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range allKeys {
		t.Setenv(k, "")
	}
}

func TestLoadDefaults(t *testing.T) {
	clearEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load with clean env: %v", err)
	}
	if c.Addr != ":8080" || c.FetchConcurrency != 8 || c.VulnTTL != 6*time.Hour {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if !c.CacheArtifacts || c.ArtifactMaxBytes != 40<<30 {
		t.Fatalf("artifact defaults: cache=%v max=%d", c.CacheArtifacts, c.ArtifactMaxBytes)
	}
	if c.ArtifactDir != "/data/artifacts" {
		t.Fatalf("derived ArtifactDir = %q", c.ArtifactDir)
	}
	if c.MetaNotFoundRefresh != 30*time.Minute || c.MetaTTL != 0 {
		t.Fatalf("meta defaults: notFound=%s ttl=%s", c.MetaNotFoundRefresh, c.MetaTTL)
	}
}

func TestLoadParsesValues(t *testing.T) {
	clearEnv(t)
	t.Setenv("ARTIFACT_MAX_BYTES", "512MB")
	t.Setenv("FETCH_CONCURRENCY", "16")
	t.Setenv("STATUS_ENABLED", "true")
	t.Setenv("VULN_TTL", "30m")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ArtifactMaxBytes != 512*1000*1000 || c.FetchConcurrency != 16 || !c.StatusEnabled || c.VulnTTL != 30*time.Minute {
		t.Fatalf("parsed wrong: %+v", c)
	}
}

// A malformed value must surface as an error naming the key — not silently
// fall back to the default.
func TestLoadMalformedAggregates(t *testing.T) {
	clearEnv(t)
	t.Setenv("FETCH_CONCURRENCY", "abc")
	t.Setenv("STATUS_ENABLED", "maybe")
	t.Setenv("VULN_TTL", "6hours")
	t.Setenv("ARTIFACT_MAX_BYTES", "lots")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for malformed env, got nil")
	}
	for _, want := range []string{"FETCH_CONCURRENCY", "STATUS_ENABLED", "VULN_TTL", "ARTIFACT_MAX_BYTES"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %s: %v", want, err)
		}
	}
}

func TestValidate(t *testing.T) {
	base := func() Config {
		return Config{
			Addr:             ":8080",
			NPMUpstream:      "https://registry.npmjs.org",
			PyPIUpstream:     "https://pypi.org",
			GoUpstream:       "https://proxy.golang.org",
			CacheArtifacts:   true,
			ArtifactMaxBytes: 1 << 20,
			VulnTTL:          time.Hour,
			FetchConcurrency: 8,
			LogLevel:         "info",
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	cases := map[string]func(*Config){
		"ADDR":               func(c *Config) { c.Addr = "not-an-addr" },
		"NPM_UPSTREAM":       func(c *Config) { c.NPMUpstream = "ftp://x" },
		"missing host":       func(c *Config) { c.PyPIUpstream = "https://" },
		"FETCH_CONCURRENCY":  func(c *Config) { c.FetchConcurrency = 0 },
		"ARTIFACT_MAX_BYTES": func(c *Config) { c.ArtifactMaxBytes = 0 },
		"LOG_LEVEL":          func(c *Config) { c.LogLevel = "loud" },
		"VULN_TTL":           func(c *Config) { c.VulnTTL = -time.Second },
	}
	for name, mut := range cases {
		c := base()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", name)
		}
	}

	// Artifact size of 0 is fine when caching is disabled.
	c := base()
	c.CacheArtifacts = false
	c.ArtifactMaxBytes = 0
	if err := c.Validate(); err != nil {
		t.Errorf("0 bytes with caching off should be valid: %v", err)
	}
}
