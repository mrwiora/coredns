package sazu

import (
	"context"
	"hash/fnv"
	"strings"
	"sync"
	"time"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

// log follows the CoreDNS convention: Info/Warning/Error always print;
// Debug only once the Corefile loads the debug plugin.
var log = clog.NewWithPlugin("sazu")

// Sazu is the CoreDNS plugin implementing SAZU: zone owners push
// DNSSEC-signed zone content in RFC 2136 UPDATE messages authenticated by
// SIG(0) (RFC 2931) with the zone's own keys, over UDP, TCP or DNS over
// HTTPS (§9). See the protocol specification (readme.md in
// github.com/mrwiora/sazu).
type Sazu struct {
	Next plugin.Handler

	Zones       []string
	Store       *Store
	Keys        *KeyRegistry
	Contacts    *ContactRegistry
	Validator   ChainValidator
	Capture     *RawCapture
	RateLimiter *RateLimiter

	// IPRateLimiter enforces a global, per-source-IP flood/scan throttle
	// (§11.2's ERR_RATE_LIMITED), independent of RateLimiter's per-zone
	// daily quota: it bounds total UPDATE attempt volume from one address
	// regardless of which zone name(s) it targets, closing the gap a
	// per-zone-only quota leaves open against an attacker probing many
	// different candidate zone names from one address. Checked before
	// anything else in serveUpdate -- before SIG(0) verification, even --
	// since it exists to bound raw attempt volume, not just successfully
	// authenticated ones.
	IPRateLimiter *IPRateLimiter

	// Versions holds every zone's control-state version -- the counter
	// control changes must name as a prerequisite (see version.go).
	Versions *VersionRegistry

	// Pending holds DS-only KSK rollovers waiting out RolloverHoldDown
	// (see rollover.go).
	Pending *PendingRollovers

	// RolloverHoldDown is how long a KSK rollover not co-signed by the
	// old KSK waits before it can complete. setup.go defaults it to
	// DefaultRolloverHoldDown; zero applies such rollovers immediately.
	RolloverHoldDown time.Duration

	// now returns the current time; nil means time.Now. Tests override
	// it to step past a hold-down.
	now func() time.Time

	// SkipVersionCheck turns off the version-prerequisite requirement.
	// Only this package's own tests set it, for the many tests about
	// something else that build control messages by hand; the zero
	// value, and everything setup.go builds, enforces it.
	SkipVersionCheck bool

	// MaxSIG0Lifetime caps a SIG(0) record's validity window
	// (expiration - inception). Zero means DefaultMaxSIG0Lifetime.
	MaxSIG0Lifetime time.Duration

	// ChainLimiter bounds how often one source may make this server walk
	// the chain of trust for one zone. An attempt by a key not yet proven
	// is counted here and never against the zone's own quota, which would
	// let anyone use it up.
	ChainLimiter *ChainLimiter

	// Segments stages content pushes sent in several messages.
	Segments *SegmentStore

	// DB, if non-nil, persists every accepted UPDATE (see db.go): a
	// restart replays it back into Store/Keys instead of starting empty.
	// Nil is a fully supported mode -- purely in-memory, matching every
	// behavior this plugin had before persistence existed (what all of
	// this package's unit tests still use).
	DB *DB

	// InsecureSkipChainValidation disables the §7.2 chain-of-trust
	// cross-check at first contact. It exists purely for local testing,
	// where there is no real parent zone to publish a DS record against
	// -- see the onboarding guide. Never set true in production: with it
	// set, any self-signed key claiming any zone name is accepted on
	// first contact, which is exactly the spoofable behavior the
	// cross-check exists to prevent.
	InsecureSkipChainValidation bool

	// updateLocks serializes the authenticate-evaluate-apply sequence of
	// UPDATEs to the same zone, so a slow chain-of-trust walk for one
	// zone doesn't hold up pushes to others. See zoneLockStripes.
	updateLocks zoneLocks
	// sharedLocks, if set, is used instead: the locks of a state this
	// instance shares with others, see setup.go.
	sharedLocks *zoneLocks
}

type zoneLocks [zoneLockStripes]sync.Mutex

// zoneLockStripes is how many lock stripes updateLockFor spreads zone
// names across: a fixed array rather than a map with an entry per zone
// name ever presented, which an attacker could grow without bound. Two
// zones share a stripe 1 time in 64.
const zoneLockStripes = 64

// updateLockFor returns the lock stripe for zone -- the same stripe
// every time for the same (case- and FQDN-normalized) zone name, so
// concurrent updates to that zone still serialize correctly against
// each other, while updates to a different zone very likely land on a
// different stripe and proceed independently.
func (s *Sazu) updateLockFor(zone string) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(normalizeZone(zone)))
	locks := &s.updateLocks
	if s.sharedLocks != nil {
		locks = s.sharedLocks
	}
	return &locks[h.Sum32()%zoneLockStripes]
}

func (s *Sazu) Name() string { return "sazu" }

// ServeDNS implements plugin.Handler. s.Zones (from the Corefile) sets
// this instance's *static scope* -- e.g. "." to accept any domain at
// all, or a narrower umbrella zone to only accept subdomains delegated
// under one zone -- and is deliberately kept separate from which zones
// have actually been onboarded (dynamic, in s.Store): that separation is
// what lets a new customer domain be onboarded by sending it a signed
// push, with no Corefile edit or server restart needed per domain.
func (s *Sazu) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	// Claim this UPDATE's captured bytes first, whatever happens to the
	// request next: an entry left behind by a request refused early (out
	// of scope, malformed, rate-limited) would otherwise sit in the
	// bounded capture table until evicted, crowding out legitimate ones.
	var raw []byte
	var haveRaw bool
	if r.Opcode == dns.OpcodeUpdate {
		raw, haveRaw = s.Capture.Take(w.RemoteAddr(), r.Id)
	}

	if len(r.Question) != 1 {
		return plugin.NextOrFailure(s.Name(), s.Next, ctx, w, r)
	}
	qname := r.Question[0].Name

	if r.Opcode == dns.OpcodeUpdate {
		// RFC 2136: the "question" of an UPDATE message is the zone
		// section, naming the zone directly -- no suffix matching, and
		// it may well be a zone never seen before (first contact).
		if plugin.Zones(s.Zones).Matches(qname) == "" {
			if s.Next == nil {
				// RFC 2136 §3.1.1: not authoritative for the zone named.
				return dns.RcodeNotAuth, nil
			}
			return plugin.NextOrFailure(s.Name(), s.Next, ctx, w, r)
		}
		return s.serveUpdate(ctx, w, r, qname, raw, haveRaw)
	}

	if m, ok := s.versionAnswer(r); ok {
		state := request.Request{W: w, Req: r}
		state.SizeAndDo(m)
		return writeMsg(w, m)
	}

	// Ordinary query: find which *onboarded* zone (if any) qname falls
	// under -- a lookup against live state, not the static Corefile
	// list, since many customer zones can share one broad "sazu ." scope.
	// A qname within s.Zones' scope but never actually onboarded falls
	// through to Next rather than NXDOMAIN, so a broad scope like "."
	// doesn't swallow every other zone/plugin on the same server.
	_, z, ok := s.Store.FindZoneForName(qname)
	if !ok {
		return s.nextOrRefuse(ctx, w, r, qname, "not an onboarded zone")
	}
	return s.serveQuery(w, r, z)
}

// nextOrRefuse falls through to Next exactly like plugin.NextOrFailure,
// except when Next is nil: rather than that generic helper's SERVFAIL
// (its "no next plugin found" is a signal aimed at a misconfigured
// Corefile missing a catch-all, easily misread as sazu itself being
// broken or missing), it returns REFUSED directly -- the same
// convention plugin/auto already uses for exactly this situation ("If
// no next plugin is configured, it's more correct to return REFUSED as
// auto acts as an authoritative server"), which applies to sazu just as
// directly: declining a name that isn't one of its onboarded zones is
// an ordinary, everyday answer an authoritative server gives, not the
// kind of thing SERVFAIL exists to signal. reason is logged at debug
// level so an operator has a clear trail for *why* sazu declined a
// given query, in sazu's own logs, before whatever the final rcode
// becomes downstream.
func (s *Sazu) nextOrRefuse(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, qname, reason string) (int, error) {
	if s.Next == nil {
		log.Debugf("query %s: %s, refusing (no next plugin configured to try instead)", qname, reason)
		return dns.RcodeRefused, nil
	}
	return plugin.NextOrFailure(s.Name(), s.Next, ctx, w, r)
}

func (s *Sazu) serveQuery(w dns.ResponseWriter, r *dns.Msg, z *ZoneData) (int, error) {
	q := r.Question[0]
	qname := strings.ToLower(dns.Fqdn(q.Name))
	// The DS RRset at a zone cut belongs to the parent (RFC 4035 §3.1.4.1):
	// when this server also hosts the parent, answer DS at the child's
	// apex from there.
	if q.Qtype == dns.TypeDS && qname == z.Origin && qname != "." {
		i, _ := dns.NextLabel(qname, 0)
		if _, parent, ok := s.Store.FindZoneForName(qname[i:]); ok {
			z = parent
		}
	}

	// Onboarded, but no content pushed yet: only the DNSKEY RRset can be
	// answered. Without a SOA a negative answer would be malformed (RFC
	// 2308), so everything else is a zone that isn't loaded.
	if z.SOA() == nil && (qname != z.Origin || q.Qtype != dns.TypeDNSKEY) {
		return dns.RcodeServerFailure, nil
	}

	state := request.Request{W: w, Req: r}
	a := z.Answer(qname, q.Qtype, QueryOptions{DO: isDNSSECRequested(r), MinimalANY: state.Proto() == "udp"})
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = a.Authoritative
	m.Rcode = a.Rcode
	m.Answer, m.Ns, m.Extra = a.Answer, a.Ns, a.Extra
	log.Debugf("query %s/%s (zone %s): rcode=%s answer=%d authority=%d additional=%d",
		q.Name, dns.TypeToString[q.Qtype], z.Origin, dns.RcodeToString[m.Rcode], len(m.Answer), len(m.Ns), len(m.Extra))

	// EDNS (RFC 6891) and the DO bit (RFC 3225) are echoed, and the reply
	// is truncated to what the client can receive.
	state.SizeAndDo(m)
	m = state.Scrub(m)
	return writeMsg(w, m)
}

// isDNSSECRequested reports whether r carries the EDNS0 DO bit -- the
// signal a validating resolver (or any DNSSEC-aware client) sets to ask
// for RRSIGs alongside ordinary answers.
func isDNSSECRequested(r *dns.Msg) bool {
	opt := r.IsEdns0()
	return opt != nil && opt.Do()
}

// connectionOriented reports whether this UPDATE arrived over a
// transport that requires a completed handshake -- proof of actually
// controlling the claimed source address -- before either side can
// exchange any real data: TCP, or HTTPS/HTTP3 (both TLS-over-TCP and
// QUIC perform their own handshake-based address validation), as opposed
// to plain UDP, where a single forged packet can claim any source
// address at all with nothing to disprove it.
//
// HTTPS/HTTP3 is detected via dnsserver.RawRequestKey's presence on ctx
// -- set unconditionally by both ServeHTTP methods -- rather than by
// inspecting w.RemoteAddr()'s concrete net.Addr type: ServerHTTPS3
// happens to construct its DoHWriter's RemoteAddr as a *net.UDPAddr
// (QUIC itself runs over UDP), which would otherwise look
// indistinguishable from plain, spoofable UDP by address type alone,
// even though QUIC's own handshake makes it just as address-validated
// as TCP.
func connectionOriented(ctx context.Context, w dns.ResponseWriter) bool {
	if _, isHTTP := ctx.Value(dnsserver.RawRequestKey{}).([]byte); isHTTP {
		return true
	}
	addr := w.RemoteAddr()
	return addr != nil && addr.Network() == "tcp"
}

// containsAPEXSOA reports whether updateOps adds a real SOA record at
// zone's apex.
func containsAPEXSOA(updateOps []dns.RR, zone string) bool {
	zoneLower := strings.ToLower(dns.Fqdn(zone))
	for _, rr := range updateOps {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		h := soa.Header()
		if h.Rdlength > 0 && strings.EqualFold(h.Name, zoneLower) {
			return true
		}
	}
	return false
}

// changesServedContent reports whether updateOps touches anything but the
// apex DNSKEY RRset and its RRSIGs -- the only thing an update may change
// without replacing the whole zone. The denial chain counts as content: a
// record of it added or deleted on its own would leave a chain that no
// longer describes the zone.
func changesServedContent(updateOps []dns.RR, zone string) bool {
	for _, rr := range updateOps {
		h := rr.Header()
		if !strings.EqualFold(h.Name, dns.Fqdn(zone)) {
			return true
		}
		if h.Rrtype == dns.TypeDNSKEY {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok && h.Class == dns.ClassINET && sig.TypeCovered == dns.TypeDNSKEY {
			continue
		}
		return true
	}
	return false
}

func (s *Sazu) timeNow() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Sazu) maxSIG0Lifetime() time.Duration {
	if s.MaxSIG0Lifetime > 0 {
		return s.MaxSIG0Lifetime
	}
	return DefaultMaxSIG0Lifetime
}

// touchesDNSKEY reports whether updateOps changes, or re-signs, zone's
// apex DNSKEY RRset in any way: an add or delete of a DNSKEY at the
// apex, a delete of the apex's whole RRset or name, or an RRSIG covering
// the DNSKEY RRset.
func touchesDNSKEY(updateOps []dns.RR, zone string) bool {
	for _, rr := range updateOps {
		h := rr.Header()
		if !strings.EqualFold(h.Name, dns.Fqdn(zone)) {
			continue
		}
		switch h.Rrtype {
		case dns.TypeDNSKEY:
			return true
		case dns.TypeANY:
			if h.Class == dns.ClassANY {
				return true // §2.5.3 delete all RRsets from the apex name
			}
		case dns.TypeRRSIG:
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeDNSKEY {
				return true
			}
		}
	}
	return false
}

// hasNonDNSKEYDeletes reports whether updateOps contains an RFC 2136
// delete (class ANY or NONE) of anything but a DNSKEY.
func hasNonDNSKEYDeletes(updateOps []dns.RR) bool {
	for _, rr := range updateOps {
		h := rr.Header()
		if (h.Class == dns.ClassANY || h.Class == dns.ClassNONE) && h.Rrtype != dns.TypeDNSKEY {
			return true
		}
	}
	return false
}

// addedDNSKEYs returns every Add-shaped DNSKEY at zone's apex among
// updateOps.
func addedDNSKEYs(updateOps []dns.RR, zone string) []*dns.DNSKEY {
	var out []*dns.DNSKEY
	for _, rr := range updateOps {
		key, ok := rr.(*dns.DNSKEY)
		if ok && key.Hdr.Class == dns.ClassINET && key.Hdr.Rdlength > 0 && strings.EqualFold(key.Hdr.Name, dns.Fqdn(zone)) {
			out = append(out, key)
		}
	}
	return out
}

// resultingDNSKEYSet applies updateOps' DNSKEY-relevant operations, in
// order and with RFC 2136 §2.5 semantics, to current (the apex DNSKEY
// RRset served today) and returns the set that would be served after the
// update. A full push's purge never touches the DNSKEY RRset, so this
// holds for every kind of update.
func resultingDNSKEYSet(current []dns.RR, updateOps []dns.RR, zone string) []*dns.DNSKEY {
	var set []*dns.DNSKEY
	for _, rr := range current {
		if key, ok := rr.(*dns.DNSKEY); ok {
			set = append(set, key)
		}
	}
	for _, rr := range updateOps {
		h := rr.Header()
		if !strings.EqualFold(h.Name, dns.Fqdn(zone)) {
			continue
		}
		switch {
		case h.Rrtype == dns.TypeDNSKEY && h.Class == dns.ClassINET && h.Rdlength > 0:
			key := rr.(*dns.DNSKEY)
			if !containsKey(set, key) {
				set = append(set, key)
			}
		case h.Rrtype == dns.TypeDNSKEY && h.Class == dns.ClassNONE:
			key := rr.(*dns.DNSKEY)
			kept := set[:0:0]
			for _, k := range set {
				if !sameKey(k, key) {
					kept = append(kept, k)
				}
			}
			set = kept
		case h.Class == dns.ClassANY && h.Rdlength == 0 && (h.Rrtype == dns.TypeDNSKEY || h.Rrtype == dns.TypeANY):
			set = nil
		}
	}
	return set
}

// sameKey reports whether a and b are the same DNSKEY, ignoring TTL and
// owner-name case.
func sameKey(a, b *dns.DNSKEY) bool {
	return a.Flags == b.Flags && a.Protocol == b.Protocol && a.Algorithm == b.Algorithm && a.PublicKey == b.PublicKey
}

func containsKey(set []*dns.DNSKEY, key *dns.DNSKEY) bool {
	for _, k := range set {
		if sameKey(k, key) {
			return true
		}
	}
	return false
}

// sameKeySet reports whether a and b hold the same keys, ignoring order
// and duplicates.
func sameKeySet(a, b []*dns.DNSKEY) bool {
	for _, k := range a {
		if !containsKey(b, k) {
			return false
		}
	}
	for _, k := range b {
		if !containsKey(a, k) {
			return false
		}
	}
	return true
}

func writeMsg(w dns.ResponseWriter, m *dns.Msg) (int, error) {
	if err := w.WriteMsg(m); err != nil {
		return dns.RcodeServerFailure, err
	}
	return dns.RcodeSuccess, nil
}

// The SAZU status codes (§10), reported in an RFC 8914 Extended DNS
// Error (see replyWithStatusDetail and edeCode).

// statusErrNoDSPublished: the parent publishes no DS for the zone, so a
// first-contact or rollover key can't be anchored yet.
const statusErrNoDSPublished = "ERR_NO_DS_PUBLISHED"

// statusErrUnknownSigner: the parent publishes a DS for the zone, but
// none matches the candidate key -- typically the zone's current host
// already signs it (e.g. mid-migration).
const statusErrUnknownSigner = "ERR_UNKNOWN_SIGNER"

// statusErrSigInvalid: a pushed RRset has no RRSIG that verifies against
// a key allowed to sign it.
const statusErrSigInvalid = "ERR_SIG_INVALID"

// statusErrWeakAlgorithm: the candidate key's algorithm is below the
// §11.3 floor (RFC 8624 §3.1) -- see algorithm.go.
const statusErrWeakAlgorithm = "ERR_WEAK_ALGORITHM"

// statusErrQuotaExceeded: the zone has used its content-push or
// key-management quota for the rolling 24 hours (§11.2, RateLimiter).
const statusErrQuotaExceeded = "ERR_QUOTA_EXCEEDED"

// statusErrRateLimited: the source address exceeded the per-address
// UPDATE rate (§11.2, IPRateLimiter), whatever zone it targets.
const statusErrRateLimited = "ERR_RATE_LIMITED"

// statusErrTransportNotAllowed: a first-contact or KSK-rollover attempt
// arrived over UDP, where the source address isn't validated -- see
// connectionOriented.
const statusErrTransportNotAllowed = "ERR_TRANSPORT_NOT_ALLOWED"

// statusErrStaleSerial: the push's SOA serial isn't newer than the served
// one, or its SOA prerequisite (RFC 2136 §2.4.2) no longer matches -- see
// EvaluatePrerequisites.
const statusErrStaleSerial = "ERR_STALE_SERIAL"

// statusErrFirstContactNeedsKSK: a first-contact candidate DNSKEY lacks
// the SEP (KSK) flag; only a KSK can establish a zone's trust (keys.go).
const statusErrFirstContactNeedsKSK = "ERR_FIRST_CONTACT_REQUIRES_KSK"

// statusErrExpiredSignature: a pushed RRSIG verifies but is outside its
// validity window -- re-sign and push again.
const statusErrExpiredSignature = "ERR_EXPIRED_SIGNATURE"

// statusErrDecommissionRequiresKSK: a decommission directive
// (decommission.go) was authenticated by something other than the
// pinned KSK.
const statusErrDecommissionRequiresKSK = "ERR_DECOMMISSION_REQUIRES_KSK"

// statusErrRequiresKSK: an update that changes the zone's DNSKEY RRset
// or its registered contact was authenticated by a ZSK. Only the pinned
// KSK may do either -- see the check in serveUpdate.
const statusErrRequiresKSK = "ERR_KEY_MANAGEMENT_REQUIRES_KSK"

// statusErrFullZoneRequired: an update changed served content without
// carrying the zone's apex SOA, i.e. it wasn't a complete replacement of
// the zone -- the only kind of content change SAZU accepts.
const statusErrFullZoneRequired = "ERR_FULL_ZONE_REQUIRED"

// statusErrDNSKEYSetMismatch: an update touching the DNSKEY RRset
// didn't carry that RRset complete, or the RRset it would leave served
// isn't exactly the pinned KSK plus the registered ZSKs.
const statusErrDNSKEYSetMismatch = "ERR_DNSKEY_RRSET_MISMATCH"

// statusErrVersionRequired: a control change (or a zone's first content
// push) carried no version prerequisite -- see version.go.
const statusErrVersionRequired = "ERR_VERSION_REQUIRED"

// statusErrStaleVersion: the version prerequisite doesn't match the
// zone's current version -- a replay, or something else changed the
// zone's control state since the client read it. Re-read and re-sign.
const statusErrStaleVersion = "ERR_STALE_VERSION"

// statusErrSIG0LifetimeTooLong: the SIG(0) record's validity window is
// longer than the server accepts -- see DefaultMaxSIG0Lifetime.
const statusErrSIG0LifetimeTooLong = "ERR_SIG0_LIFETIME_TOO_LONG"

// statusErrRolloverPending: a KSK rollover not co-signed by the current
// KSK is waiting out its hold-down; the EXTRA-TEXT's detail says when it
// can complete. See rollover.go.
const statusErrRolloverPending = "ERR_ROLLOVER_PENDING"

// statusErrWeakDSDigest: the candidate KSK matches a DS at the parent,
// but only one with a SHA-1 digest (§7.2 accepts SHA-256/SHA-384 only).
const statusErrWeakDSDigest = "ERR_WEAK_DS_DIGEST"

// statusErrZoneTooLarge: a segmented push exceeds the server's size limit,
// or the server has no room to stage it (segment.go).
const statusErrZoneTooLarge = "ERR_ZONE_TOO_LARGE"

// StatusSegmentStored accompanies NOERROR for a segment that was stored
// while others of its push are still missing: nothing is served yet.
const StatusSegmentStored = "SEGMENT_STORED"

// statusErrInvalidZoneContent: a content push breaks a rule every zone
// has to follow (see checkZoneContent); the detail names it.
const statusErrInvalidZoneContent = "ERR_INVALID_ZONE_CONTENT"

// edeCode returns the RFC 8914 INFO-CODE a status is reported under: the
// specific registered code where there is one, 18 (Prohibited) for any
// other refusal, 0 (Other Error) for the rest. The SAZU code itself
// always travels as the EXTRA-TEXT.
func edeCode(rcode int, status string) uint16 {
	switch status {
	case statusErrWeakAlgorithm:
		return dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm
	case statusErrWeakDSDigest:
		return dns.ExtendedErrorCodeUnsupportedDSDigestType
	case statusErrSigInvalid:
		return dns.ExtendedErrorCodeDNSBogus
	case statusErrExpiredSignature:
		return dns.ExtendedErrorCodeSignatureExpired
	}
	if rcode == dns.RcodeRefused {
		return dns.ExtendedErrorCodeProhibited
	}
	return dns.ExtendedErrorCodeOther
}

// ResponseStatus returns the SAZU status code and detail a response
// reports in its RFC 8914 Extended DNS Error, if it carries one.
func ResponseStatus(m *dns.Msg) (status, detail string, ok bool) {
	opt := m.IsEdns0()
	if opt == nil {
		return "", "", false
	}
	for _, o := range opt.Option {
		if ede, isEDE := o.(*dns.EDNS0_EDE); isEDE && ede.ExtraText != "" {
			status, detail, _ = strings.Cut(ede.ExtraText, ": ")
			return status, detail, true
		}
	}
	return "", "", false
}

// replyWithStatusDetail replies to r with rcode. When the request carried
// EDNS(0), the reply does too (RFC 6891 §7), and a non-empty status is
// reported as an RFC 8914 Extended DNS Error: INFO-CODE from edeCode,
// the status code as EXTRA-TEXT, with an optional human-readable detail
// appended as "STATUS: detail".
func replyWithStatusDetail(w dns.ResponseWriter, r *dns.Msg, rcode int, status, detail string) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Rcode = rcode
	if r.IsEdns0() != nil {
		m.SetEdns0(dns.DefaultMsgSize, false)
		if status != "" {
			text := status
			if detail != "" {
				text += ": " + detail
			}
			opt := m.IsEdns0()
			opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: edeCode(rcode, status), ExtraText: text})
		}
	}
	return writeMsg(w, m)
}
