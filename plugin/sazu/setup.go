package sazu

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"

	"github.com/miekg/dns"
)

func init() { plugin.Register("sazu", setup) }

func setup(c *caddy.Controller) error {
	cfg, err := parseSazu(c)
	if err != nil {
		return plugin.Error("sazu", err)
	}

	config := dnsserver.GetConfig(c)
	// UPDATE is rejected with NotImplemented unless a plugin opts a config
	// in -- this is what lets our own UPDATE handling below actually run.
	config.AllowOpcode(dns.OpcodeUpdate)

	// SIG(0) is verified over the exact bytes the client sent.
	config.CaptureRawRequests(dns.OpcodeUpdate)

	validator := NewValidator()
	if cfg.trustAnchorPath != "" {
		file, err := OpenAnchorFile(cfg.trustAnchorPath)
		if err != nil {
			return plugin.Error("sazu", err)
		}
		validator.AnchorFile = file
	}

	st, err := openState(c, cfg)
	if err != nil {
		return plugin.Error("sazu", err)
	}
	s := &Sazu{
		Zones:                       cfg.zones,
		Validator:                   validator,
		InsecureSkipChainValidation: cfg.insecureSkipChainValidation,
		MaxSIG0Lifetime:             cfg.maxSIG0Lifetime,
		RolloverHoldDown:            cfg.limits.rolloverHoldDown,
		RateLimiter:                 st.rate,
		IPRateLimiter:               st.ip,
		ChainLimiter:                st.chain,
		Segments:                    st.segments,
		Store:                       st.store,
		Keys:                        st.keys,
		Contacts:                    st.contacts,
		Versions:                    st.versions,
		Pending:                     st.pending,
		DB:                          st.db,
		sharedLocks:                 &st.locks,
	}

	config.AddPlugin(func(next plugin.Handler) plugin.Handler {
		s.Next = next
		return s
	})

	return nil
}

// zoneState is everything known about the zones. There is one per db in the
// process, shared by the server blocks using it -- one per transport, say --
// and by the old and the new instance that overlap while the Corefile is
// reloaded. An update accepted by one is so known to all, and serialized by
// the same locks: a push over HTTPS is served on port 53 at once, and none
// can apply an update another one knows to be stale.
type zoneState struct {
	store    *Store
	keys     *KeyRegistry
	contacts *ContactRegistry
	versions *VersionRegistry
	pending  *PendingRollovers
	db       *DB
	locks    zoneLocks

	// file identifies the db: one put in its place is loaded anew.
	file os.FileInfo
	refs int
	// latest is the state the last instance uses, whose counters a reload
	// that doesn't change the limits carries on with.
	latest *state
}

// state is a zoneState and the limits an instance enforces on it.
type state struct {
	*zoneState
	limits   limits
	segments *SegmentStore
	rate     *RateLimiter
	ip       *IPRateLimiter
	chain    *ChainLimiter
}

// limits are the settings server blocks sharing a db have to agree on.
type limits struct {
	fullPushesPerDay          int
	keyManagementPushesPerDay int
	ipUpdatesPerMinute        int
	rolloverHoldDown          time.Duration
	maxZoneSize               int
}

func newState(zs *zoneState, l limits) *state {
	return &state{
		zoneState: zs,
		limits:    l,
		segments:  NewSegmentStore(l.maxZoneSize),
		rate:      NewRateLimiter(l.fullPushesPerDay, l.keyManagementPushesPerDay),
		ip:        NewIPRateLimiter(l.ipUpdatesPerMinute),
		chain:     NewChainLimiter(DefaultChainAttemptsPerHour),
	}
}

var (
	zoneStatesMu sync.Mutex
	zoneStates   = make(map[string]*zoneState) // by absolute path of the db
)

type stateKey struct{ dbPath string }

// openState returns the state for cfg: the one another block of this server
// already uses with the same db, or a new one.
func openState(c *caddy.Controller, cfg sazuConfig) (*state, error) {
	if cfg.dbPath == "" {
		// §6.3 and §8.2 need versions and pending rollovers to survive a
		// restart; without them, old control messages could apply again.
		log.Warning("no db configured: zones, keys and versions are lost on restart, use this for testing only")
		return newState(&zoneState{
			store:    NewStore(),
			keys:     NewKeyRegistry(),
			contacts: NewContactRegistry(),
			versions: NewVersionRegistry(),
			pending:  NewPendingRollovers(),
		}, cfg.limits), nil
	}

	path, err := filepath.Abs(cfg.dbPath)
	if err != nil {
		return nil, err
	}
	key := stateKey{path}
	if st, ok := c.Get(key).(*state); ok {
		if st.limits != cfg.limits {
			return nil, fmt.Errorf("server blocks using db %s must have the same rate_limit, ip_rate_limit, rollover_hold_down and max_zone_size", cfg.dbPath)
		}
		return st, nil
	}

	zoneStatesMu.Lock()
	defer zoneStatesMu.Unlock()
	zs := zoneStates[path]
	if zs != nil {
		if file, err := os.Stat(path); err != nil || !os.SameFile(file, zs.file) {
			zs = nil
		}
	}
	if zs == nil {
		if zs, err = loadZoneState(path); err != nil {
			return nil, err
		}
		zoneStates[path] = zs
	}
	zs.refs++
	st := zs.latest
	if st == nil || st.limits != cfg.limits {
		st = newState(zs, cfg.limits)
		zs.latest = st
	}
	c.Set(key, st)
	c.OnShutdown(func() error { return zs.release(path) })
	return st, nil
}

// release gives up one instance's use of zs, and closes it after the last.
// (An instance that fails to start never gets here. That only keeps the db
// open, which the instance still running needs anyway.)
func (zs *zoneState) release(path string) error {
	zoneStatesMu.Lock()
	defer zoneStatesMu.Unlock()
	if zs.refs--; zs.refs > 0 {
		return nil
	}
	if zoneStates[path] == zs {
		delete(zoneStates, path)
	}
	return zs.db.Close()
}

func loadZoneState(path string) (zs *zoneState, err error) {
	db, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			db.Close()
		}
	}()
	zs = &zoneState{db: db, versions: NewVersionRegistry(), pending: NewPendingRollovers()}
	if zs.file, err = os.Stat(path); err != nil {
		return nil, err
	}
	if zs.store, zs.keys, zs.contacts, err = db.LoadAll(); err != nil {
		return nil, err
	}
	versions, err := db.LoadVersions()
	if err != nil {
		return nil, err
	}
	for zone, v := range versions {
		zs.versions.Set(zone, v)
	}
	pending, err := db.LoadPendingRollovers()
	if err != nil {
		return nil, err
	}
	for zone, pr := range pending {
		zs.pending.Set(zone, pr)
	}
	return zs, nil
}

type sazuConfig struct {
	zones                       []string
	insecureSkipChainValidation bool
	dbPath                      string
	maxSIG0Lifetime             time.Duration
	trustAnchorPath             string
	limits                      limits
}

func parseSazu(c *caddy.Controller) (sazuConfig, error) {
	cfg := sazuConfig{
		maxSIG0Lifetime: DefaultMaxSIG0Lifetime,
		limits: limits{
			fullPushesPerDay:          DefaultFullPushesPerDay,
			keyManagementPushesPerDay: DefaultKeyManagementPushesPerDay,
			ipUpdatesPerMinute:        DefaultIPUpdatesPerMinute,
			rolloverHoldDown:          DefaultRolloverHoldDown,
			maxZoneSize:               DefaultMaxZoneSize,
		},
	}
	for c.Next() {
		args := c.RemainingArgs()
		cfg.zones = plugin.OriginsFromArgsOrServerBlock(args, c.ServerBlockKeys)

		for c.NextBlock() {
			// RemainingArgs, not NextArg/c.Val(), for both cases below --
			// the idiomatic way elsewhere in this codebase (see e.g.
			// plugin/hosts/setup.go) to collect a directive's own
			// arguments within a block, and to reject the wrong count.
			switch c.Val() {
			case "insecure_skip_chain_validation":
				if len(c.RemainingArgs()) != 0 {
					return sazuConfig{}, c.ArgErr()
				}
				cfg.insecureSkipChainValidation = true
			case "db":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				cfg.dbPath = args[0]
			case "rate_limit":
				// §11.2: <full-pushes-per-day> <key-management-pushes-per-day>,
				// both over a rolling 24h window -- see ratelimit.go.
				// Defaults (5/50) apply if this directive is omitted
				// entirely.
				args := c.RemainingArgs()
				if len(args) != 2 {
					return sazuConfig{}, c.ArgErr()
				}
				full, err := strconv.Atoi(args[0])
				if err != nil || full < 0 {
					return sazuConfig{}, c.Errf("rate_limit: invalid full-pushes-per-day %q", args[0])
				}
				keyMgmt, err := strconv.Atoi(args[1])
				if err != nil || keyMgmt < 0 {
					return sazuConfig{}, c.Errf("rate_limit: invalid key-management-pushes-per-day %q", args[1])
				}
				cfg.limits.fullPushesPerDay = full
				cfg.limits.keyManagementPushesPerDay = keyMgmt
			case "ip_rate_limit":
				// §11.2: <updates-per-minute>, the global, per-source-IP
				// flood/scan throttle -- see ipratelimit.go. Default (30)
				// applies if this directive is omitted entirely.
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				perMinute, err := strconv.Atoi(args[0])
				if err != nil || perMinute < 0 {
					return sazuConfig{}, c.Errf("ip_rate_limit: invalid updates-per-minute %q", args[0])
				}
				cfg.limits.ipUpdatesPerMinute = perMinute
			case "rollover_hold_down":
				// How long a KSK rollover not co-signed by the old KSK
				// waits -- see rollover.go. 0 disables the hold-down.
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				d, err := time.ParseDuration(args[0])
				if err != nil || d < 0 {
					return sazuConfig{}, c.Errf("rollover_hold_down: invalid duration %q", args[0])
				}
				cfg.limits.rolloverHoldDown = d
			case "max_zone_size":
				// Bytes a segmented push may add up to -- see segment.go.
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				n, err := strconv.Atoi(args[0])
				if err != nil || n < 0 || n > 1<<30 {
					return sazuConfig{}, c.Errf("max_zone_size: invalid size %q (bytes, at most 1 GiB)", args[0])
				}
				cfg.limits.maxZoneSize = n
			case "trust_anchor":
				// A file of root DS/DNSKEY trust anchors replacing the
				// built-in ones -- see LoadTrustAnchors.
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				cfg.trustAnchorPath = args[0]
			case "max_sig0_lifetime":
				// Longest accepted SIG(0) validity window -- see
				// DefaultMaxSIG0Lifetime. Default applies if omitted.
				args := c.RemainingArgs()
				if len(args) != 1 {
					return sazuConfig{}, c.ArgErr()
				}
				d, err := time.ParseDuration(args[0])
				if err != nil || d <= 0 {
					return sazuConfig{}, c.Errf("max_sig0_lifetime: invalid duration %q", args[0])
				}
				cfg.maxSIG0Lifetime = d
			default:
				return sazuConfig{}, c.ArgErr()
			}
		}
	}
	return cfg, nil
}
