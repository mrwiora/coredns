package sazu

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
)

func TestParseSazu(t *testing.T) {
	tests := []struct {
		input        string
		shouldErr    bool
		wantZones    []string
		wantInsecure bool
		wantDBPath   string
	}{
		{
			input:     `sazu example.org.`,
			wantZones: []string{"example.org."},
		},
		{
			input: `sazu example.org. {
				rate_limit 10
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				rate_limit ten 100
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				rate_limit -1 100
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				ip_rate_limit
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				ip_rate_limit ten
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				ip_rate_limit -1
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				ip_rate_limit 10 20
			}`,
			shouldErr: true,
		},
		{
			input:     `sazu example.org. example.net.`,
			wantZones: []string{"example.org.", "example.net."},
		},
		{
			input: `sazu example.org. {
				insecure_skip_chain_validation
			}`,
			wantZones:    []string{"example.org."},
			wantInsecure: true,
		},
		{
			input: `sazu example.org. {
				db /tmp/sazu-test.db
			}`,
			wantZones:  []string{"example.org."},
			wantDBPath: "/tmp/sazu-test.db",
		},
		{
			input: `sazu example.org. {
				insecure_skip_chain_validation
				db /tmp/sazu-test.db
			}`,
			wantZones:    []string{"example.org."},
			wantInsecure: true,
			wantDBPath:   "/tmp/sazu-test.db",
		},
		{
			input: `sazu example.org. {
				db
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				db /tmp/a /tmp/b
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				insecure_skip_chain_validation extra
			}`,
			shouldErr: true,
		},
		{
			input: `sazu example.org. {
				bogus
			}`,
			shouldErr: true,
		},
	}

	for i, tc := range tests {
		c := caddy.NewTestController("dns", tc.input)
		cfg, err := parseSazu(c)
		if tc.shouldErr {
			if err == nil {
				t.Errorf("test %d: expected an error, got none", i)
			}
			continue
		}
		if err != nil {
			t.Fatalf("test %d: unexpected error: %v", i, err)
		}
		if len(cfg.zones) != len(tc.wantZones) {
			t.Fatalf("test %d: got zones %v, want %v", i, cfg.zones, tc.wantZones)
		}
		for j, z := range tc.wantZones {
			if cfg.zones[j] != z {
				t.Fatalf("test %d: zone %d = %q, want %q", i, j, cfg.zones[j], z)
			}
		}
		if cfg.insecureSkipChainValidation != tc.wantInsecure {
			t.Fatalf("test %d: insecureSkipChainValidation = %v, want %v", i, cfg.insecureSkipChainValidation, tc.wantInsecure)
		}
		if cfg.dbPath != tc.wantDBPath {
			t.Fatalf("test %d: dbPath = %q, want %q", i, cfg.dbPath, tc.wantDBPath)
		}
	}
}

func TestParseSazuRateLimitDefaultsAndOverride(t *testing.T) {
	c := caddy.NewTestController("dns", `sazu example.org.`)
	cfg, err := parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.limits.fullPushesPerDay != DefaultFullPushesPerDay || cfg.limits.keyManagementPushesPerDay != DefaultKeyManagementPushesPerDay {
		t.Fatalf("expected default quotas (%d, %d) when rate_limit is omitted, got (%d, %d)",
			DefaultFullPushesPerDay, DefaultKeyManagementPushesPerDay, cfg.limits.fullPushesPerDay, cfg.limits.keyManagementPushesPerDay)
	}

	c = caddy.NewTestController("dns", `sazu example.org. {
		rate_limit 10 100
	}`)
	cfg, err = parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.limits.fullPushesPerDay != 10 || cfg.limits.keyManagementPushesPerDay != 100 {
		t.Fatalf("expected overridden quotas (10, 100), got (%d, %d)", cfg.limits.fullPushesPerDay, cfg.limits.keyManagementPushesPerDay)
	}
}

func TestParseSazuIPRateLimitDefaultAndOverride(t *testing.T) {
	c := caddy.NewTestController("dns", `sazu example.org.`)
	cfg, err := parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.limits.ipUpdatesPerMinute != DefaultIPUpdatesPerMinute {
		t.Fatalf("expected the default per-IP quota (%d) when ip_rate_limit is omitted, got %d",
			DefaultIPUpdatesPerMinute, cfg.limits.ipUpdatesPerMinute)
	}

	c = caddy.NewTestController("dns", `sazu example.org. {
		ip_rate_limit 5
	}`)
	cfg, err = parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.limits.ipUpdatesPerMinute != 5 {
		t.Fatalf("expected the overridden per-IP quota (5), got %d", cfg.limits.ipUpdatesPerMinute)
	}
}

func TestSetupWiresPluginAndOptionalDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sazu.db")
	input := `sazu example.org. {
		insecure_skip_chain_validation
		db ` + dbPath + `
	}`
	c := caddy.NewTestController("dns", input)
	if err := setup(c); err != nil {
		t.Fatalf("setup: %v", err)
	}
	plugins := dnsserver.GetConfig(c).Plugin
	if len(plugins) != 1 {
		t.Fatalf("expected 1 plugin registered, got %d", len(plugins))
	}
	s, ok := plugins[0](nil).(*Sazu)
	if !ok || s.DB == nil {
		t.Fatalf("expected a *Sazu with its DB open, got %#v", plugins[0](nil))
	}
	// Close the DB before t.TempDir's cleanup removes it: Windows refuses
	// to delete a file that is still open.
	t.Cleanup(func() { s.DB.Close() })
}

func TestSetupWithoutDBIsPurelyInMemory(t *testing.T) {
	c := caddy.NewTestController("dns", `sazu example.org.`)
	if err := setup(c); err != nil {
		t.Fatalf("setup: %v", err)
	}
}

func TestParseSazuMaxSIG0LifetimeAndTrustAnchor(t *testing.T) {
	c := caddy.NewTestController("dns", `sazu example.org.`)
	cfg, err := parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.maxSIG0Lifetime != DefaultMaxSIG0Lifetime || cfg.trustAnchorPath != "" {
		t.Fatalf("expected defaults, got lifetime=%s anchor=%q", cfg.maxSIG0Lifetime, cfg.trustAnchorPath)
	}

	c = caddy.NewTestController("dns", `sazu example.org. {
		max_sig0_lifetime 10m
		trust_anchor /etc/unbound/root.key
	}`)
	cfg, err = parseSazu(c)
	if err != nil {
		t.Fatalf("parseSazu: %v", err)
	}
	if cfg.maxSIG0Lifetime != 10*time.Minute || cfg.trustAnchorPath != "/etc/unbound/root.key" {
		t.Fatalf("expected overrides, got lifetime=%s anchor=%q", cfg.maxSIG0Lifetime, cfg.trustAnchorPath)
	}

	for _, bad := range []string{
		"max_sig0_lifetime",
		"max_sig0_lifetime soon",
		"max_sig0_lifetime -5m",
		"trust_anchor",
		"trust_anchor a b",
	} {
		c = caddy.NewTestController("dns", "sazu example.org. {\n"+bad+"\n}")
		if _, err := parseSazu(c); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

// TestSetupRejectsUnreadableTrustAnchorFile: a configured trust anchor
// file that can't be loaded fails setup rather than silently falling
// back to the built-in anchors.
func TestSetupRejectsUnreadableTrustAnchorFile(t *testing.T) {
	c := caddy.NewTestController("dns", `sazu example.org. {
		trust_anchor `+filepath.Join(t.TempDir(), "missing.key")+`
	}`)
	if err := setup(c); err == nil {
		t.Fatalf("expected setup to fail for a missing trust anchor file")
	}
}

func TestParseSazuRolloverHoldDown(t *testing.T) {
	cfg, err := parseSazu(caddy.NewTestController("dns", `sazu example.org.`))
	if err != nil || cfg.limits.rolloverHoldDown != DefaultRolloverHoldDown {
		t.Fatalf("expected the default hold-down, got %s (%v)", cfg.limits.rolloverHoldDown, err)
	}
	cfg, err = parseSazu(caddy.NewTestController("dns", "sazu example.org. {\nrollover_hold_down 0s\n}"))
	if err != nil || cfg.limits.rolloverHoldDown != 0 {
		t.Fatalf("expected 0 to disable the hold-down, got %s (%v)", cfg.limits.rolloverHoldDown, err)
	}
	for _, bad := range []string{"rollover_hold_down", "rollover_hold_down -1h", "rollover_hold_down soon"} {
		if _, err := parseSazu(caddy.NewTestController("dns", "sazu example.org. {\n"+bad+"\n}")); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

// TestBlocksWithTheSameDBShareState: the dns:// and https:// blocks of one
// server have to act on the same zones, versions, limits and locks.
func TestBlocksWithTheSameDBShareState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sazu.db")
	c := caddy.NewTestController("dns", "")
	open := func(corefile string) (*state, error) {
		cfg, err := parseSazu(caddy.NewTestController("dns", corefile))
		if err != nil {
			t.Fatal(err)
		}
		return openState(c, cfg)
	}
	a, err := open("sazu . {\ndb " + path + "\n}")
	if err != nil {
		t.Fatal(err)
	}
	defer a.db.Close()
	if b, err := open("sazu . {\ndb " + path + "\n}"); err != nil || b != a {
		t.Fatalf("expected the same state for the same db, got %p and %p, %v", a, b, err)
	}
	if _, err := open("sazu . {\ndb " + path + "\nrate_limit 1 1\n}"); err == nil {
		t.Fatal("expected different limits on the same db to be refused")
	}
	if b, err := open("sazu ."); err != nil || b == a {
		t.Fatalf("expected a block without a db to have its own state, %v", err)
	}
}

func TestParseMaxZoneSize(t *testing.T) {
	cfg, err := parseSazu(caddy.NewTestController("dns", "sazu . {\nmax_zone_size 1000000\n}"))
	if err != nil || cfg.limits.maxZoneSize != 1000000 {
		t.Fatalf("got %+v, %v", cfg, err)
	}
	for _, bad := range []string{"max_zone_size", "max_zone_size -1", "max_zone_size big"} {
		if _, err := parseSazu(caddy.NewTestController("dns", "sazu . {\n"+bad+"\n}")); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// TestReloadSharesState: while the Corefile is reloaded, the old and the new
// instance overlap, and either may accept an update.
func TestReloadSharesState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sazu.db")
	instance := func(extra string) (*state, *caddy.Controller) {
		t.Helper()
		c := caddy.NewTestController("dns", "sazu . {\ndb "+path+"\n"+extra+"\n}")
		cfg, err := parseSazu(c)
		if err != nil {
			t.Fatal(err)
		}
		st, err := openState(c, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return st, c
	}
	before, _ := instance("")
	after, _ := instance("")
	if after != before {
		t.Error("a reload that changes no limit has to carry on with the same state and quotas")
	}
	changed, _ := instance("rate_limit 1 1")
	if changed.rate == before.rate || changed.limits.fullPushesPerDay != 1 {
		t.Error("changed limits aren't in effect")
	}
	before.versions.Set("example.org.", 7) // accepted by the old instance
	if v := changed.versions.Get("example.org."); v != 7 {
		t.Errorf("the new instance has version %d, want 7", v)
	}
	if &before.locks != &changed.locks {
		t.Error("the instances don't share their locks")
	}

	abs, _ := filepath.Abs(path)
	for range 2 {
		if err := before.release(abs); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := changed.db.LoadVersions(); err != nil {
		t.Errorf("the db was closed while an instance still used it: %v", err)
	}

	// A db restored from a backup is loaded, not the old one served on.
	if runtime.GOOS != "windows" { // which can't rename an open file
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		restored, _ := instance("")
		if restored.zoneState == changed.zoneState || restored.versions.Get("example.org.") != 0 {
			t.Error("a replaced db wasn't loaded")
		}
		if err := restored.release(abs); err != nil {
			t.Fatal(err)
		}
	}
	if err := changed.release(abs); err != nil {
		t.Fatal(err)
	}
	if _, ok := zoneStates[abs]; ok {
		t.Error("the state is kept after its last user is gone")
	}
}
