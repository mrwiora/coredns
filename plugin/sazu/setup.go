package sazu

import (
	"fmt"
	"path/filepath"
	"strconv"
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

	capture := NewRawCapture(5*time.Second, 4096)
	// A signed push carrying real RRSIGs routinely exceeds 512 bytes (RFC
	// 1035's plain-DNS-over-UDP ceiling) -- and, worse, often exceeds the
	// ~1472-byte path MTU before IP fragmentation kicks in, which gets
	// silently dropped by many networks/firewalls entirely (found the
	// hard way against a real server). Raising the UDP receive buffer
	// only helped with the first problem, not the second, so sazuctl
	// sends anything of meaningful size over TCP instead -- both
	// listeners share the same capture, since RawCapture keys entries by
	// address + message ID regardless of transport.
	config.UDPDecorateReaderFunc = capture.DecorateReaderFunc
	config.TCPDecorateReaderFunc = capture.DecorateReaderFunc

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
		Capture:                     capture,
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

// state is everything about the zones that outlives one request. Server
// blocks with the same db -- one per transport, say -- share one state, and
// with it the locks and limits: a push over HTTPS is served on port 53 at
// once, and one block can't apply an update another one knows to be stale.
type state struct {
	limits   limits
	store    *Store
	keys     *KeyRegistry
	contacts *ContactRegistry
	versions *VersionRegistry
	pending  *PendingRollovers
	segments *SegmentStore
	rate     *RateLimiter
	ip       *IPRateLimiter
	chain    *ChainLimiter
	db       *DB
	locks    zoneLocks
}

// limits are the settings blocks sharing a state have to agree on.
type limits struct {
	fullPushesPerDay          int
	keyManagementPushesPerDay int
	ipUpdatesPerMinute        int
	rolloverHoldDown          time.Duration
	maxZoneSize               int
}

type stateKey struct{ dbPath string }

// openState returns the state for cfg: the one another block of this server
// already opened from the same db, or a new one.
func openState(c *caddy.Controller, cfg sazuConfig) (*state, error) {
	key := stateKey{cfg.dbPath}
	if cfg.dbPath != "" {
		if abs, err := filepath.Abs(cfg.dbPath); err == nil {
			key.dbPath = abs
		}
		if st, ok := c.Get(key).(*state); ok {
			if st.limits != cfg.limits {
				return nil, fmt.Errorf("server blocks using db %s must have the same rate_limit, ip_rate_limit, rollover_hold_down and max_zone_size", cfg.dbPath)
			}
			return st, nil
		}
	}

	st := &state{
		limits:   cfg.limits,
		store:    NewStore(),
		keys:     NewKeyRegistry(),
		contacts: NewContactRegistry(),
		versions: NewVersionRegistry(),
		pending:  NewPendingRollovers(),
		segments: NewSegmentStore(cfg.limits.maxZoneSize),
		rate:     NewRateLimiter(cfg.limits.fullPushesPerDay, cfg.limits.keyManagementPushesPerDay),
		ip:       NewIPRateLimiter(cfg.limits.ipUpdatesPerMinute),
		chain:    NewChainLimiter(DefaultChainAttemptsPerHour),
	}
	if cfg.dbPath == "" {
		// §6.3 and §8.2 need versions and pending rollovers to survive a
		// restart; without them, old control messages could apply again.
		log.Warning("no db configured: zones, keys and versions are lost on restart, use this for testing only")
		return st, nil
	}

	db, err := Open(cfg.dbPath)
	if err != nil {
		return nil, err
	}
	if err := st.load(db); err != nil {
		db.Close()
		return nil, err
	}
	c.OnShutdown(db.Close)
	c.Set(key, st)
	return st, nil
}

func (st *state) load(db *DB) (err error) {
	st.db = db
	if st.store, st.keys, st.contacts, err = db.LoadAll(); err != nil {
		return err
	}
	versions, err := db.LoadVersions()
	if err != nil {
		return err
	}
	for zone, v := range versions {
		st.versions.Set(zone, v)
	}
	pending, err := db.LoadPendingRollovers()
	if err != nil {
		return err
	}
	for zone, pr := range pending {
		st.pending.Set(zone, pr)
	}
	return nil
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
