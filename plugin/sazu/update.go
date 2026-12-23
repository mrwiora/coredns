package sazu

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coredns/coredns/core/dnsserver"

	"github.com/miekg/dns"
)

// Processing of one UPDATE, in the order of the specification's §6.1. Every
// step fails closed, and nothing is changed before every step has passed.

// verdict is the outcome of an UPDATE. status and detail go into the
// response's Extended DNS Error.
type verdict struct {
	rcode  int
	status string
	detail string
}

func refuse(status string) *verdict { return &verdict{rcode: dns.RcodeRefused, status: status} }

func formErr(detail string) *verdict {
	return &verdict{rcode: dns.RcodeFormatError, detail: detail}
}

// roleCandidate is the audit trail's role for a key that signed a message
// but isn't the zone's KSK: anyone can make one, and a DS that matches it
// proves no more than access to the registrar account.
const roleCandidate = "candidate"

// update is one UPDATE being processed.
type update struct {
	s          *Sazu
	ctx        context.Context
	w          dns.ResponseWriter
	r          *dns.Msg
	zone       string
	raw        []byte
	remoteAddr string

	// proven is the candidate KSK the parent's DS was found to match,
	// once prove has succeeded.
	proven *dns.DNSKEY

	// For the audit trail, set only once a signature has verified.
	keyTag     *uint16
	keyRole    string
	registered bool // signed by a key registered for the zone
	control    bool
}

// serveUpdate processes one UPDATE for zone and replies to it. raw is the
// exact message received, if the server captured it (CaptureRawRequests).
func (s *Sazu) serveUpdate(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, zone string, raw []byte, ok bool) (int, error) {
	u := &update{s: s, ctx: ctx, w: w, r: r, zone: zone, raw: raw, remoteAddr: w.RemoteAddr().String()}
	v := u.run(ok)
	log.Debugf("update for %s from %s: %s %s %s", zone, u.remoteAddr, dns.RcodeToString[v.rcode], v.status, v.detail)
	u.audit(v)
	return replyWithStatusDetail(w, u.r, v.rcode, v.status, v.detail)
}

// audit records the transaction (§11.5). Left out is whatever could be
// used to flood the log from spoofed or rotating addresses: rate and
// transport rejections, and any message over UDP that no registered key
// signed. A failure to record is logged and never fails the update.
func (u *update) audit(v verdict) {
	if u.s.DB == nil || v.status == statusErrRateLimited || v.status == statusErrTransportNotAllowed {
		return
	}
	if !u.registered && !connectionOriented(u.ctx, u.w) {
		return
	}
	entry := AuditEntry{
		ID: newTransactionID(), Zone: u.zone, RemoteAddr: u.remoteAddr, Rcode: dns.RcodeToString[v.rcode],
		Status: v.status, At: time.Now(), KeyTag: u.keyTag, KeyRole: u.keyRole,
	}
	if v.rcode == dns.RcodeSuccess && u.control {
		// The signed message is what proves who authorized the change.
		entry.Message = u.raw
	}
	if err := u.s.DB.RecordTransaction(entry); err != nil {
		log.Errorf("update for %s: recording audit entry %s: %v", u.zone, entry.ID, err)
	}
}

func (u *update) run(haveRaw bool) verdict {
	s := u.s
	// Before anything else, signature checks included: this bounds raw
	// attempt volume per source, whichever zones it names.
	if s.IPRateLimiter != nil && !s.IPRateLimiter.Allow(u.remoteAddr) {
		return *refuse(statusErrRateLimited)
	}

	if !haveRaw {
		// HTTPS and HTTP/3 never pass a dns.Server's reader; the server
		// puts the request bytes on the context instead.
		if httpRaw, isHTTP := u.ctx.Value(dnsserver.RawRequestKey{}).([]byte); isHTTP {
			u.raw, haveRaw = httpRaw, true
		}
	}
	if !haveRaw {
		log.Warningf("update for %s from %s: no raw bytes captured for id %d, refusing", u.zone, u.remoteAddr, u.r.Id)
		return verdict{rcode: dns.RcodeServerFailure}
	}
	if req, ok := u.ctx.Value(dnsserver.HTTPRequestKey{}).(*http.Request); ok && req.Method != http.MethodPost {
		return *formErr("an update over HTTPS must be a POST")
	}

	// From here on, the only message looked at is the one parsed from raw,
	// the bytes SIG(0) is verified against. The message the server handed
	// in is only correlated with them by source address and message ID, so
	// a spoofed packet could otherwise pair its own content with someone
	// else's signed bytes.
	signed := new(dns.Msg)
	if err := signed.Unpack(u.raw); err != nil ||
		signed.Id != u.r.Id || signed.Opcode != dns.OpcodeUpdate || signed.Response ||
		len(signed.Question) != 1 || !strings.EqualFold(signed.Question[0].Name, u.zone) ||
		signed.Question[0].Qtype != dns.TypeSOA || signed.Question[0].Qclass != dns.ClassINET {
		log.Warningf("update for %s from %s: captured bytes for id %d are not this request, refusing", u.zone, u.remoteAddr, u.r.Id)
		return *formErr("")
	}
	u.r = signed

	v, candidate := u.locked()
	if candidate == nil {
		return v
	}
	// The chain-of-trust walk makes outbound queries and can take seconds.
	// It runs without the zone's lock, so that nobody can keep an owner's
	// updates waiting by presenting keys of their own; the message is then
	// processed again from the start, against the zone's state by then.
	if bad := u.prove(candidate); bad != nil {
		return *bad
	}
	u.proven = candidate
	v, candidate = u.locked()
	if candidate != nil {
		return verdict{rcode: dns.RcodeServerFailure} // can't happen: the message has one candidate
	}
	return v
}

// locked runs process under the zone's update lock.
func (u *update) locked() (verdict, *dns.DNSKEY) {
	lock := u.s.updateLockFor(u.zone)
	lock.Lock()
	defer lock.Unlock()
	return u.process()
}

// prove runs the §7.2 chain-of-trust check for candidate.
func (u *update) prove(candidate *dns.DNSKEY) *verdict {
	s := u.s
	if s.ChainLimiter != nil && !s.ChainLimiter.Allow(u.zone, u.remoteAddr) {
		return refuse(statusErrRateLimited)
	}
	log.Infof("update for %s: checking the chain of trust for key tag %d", u.zone, candidate.KeyTag())
	start := time.Now()
	err := s.Validator.VerifyChainOfTrust(u.zone, candidate)
	log.Infof("update for %s: chain-of-trust check finished in %s, err=%v", u.zone, time.Since(start), err)
	if err == nil {
		return nil
	}
	var ce *ChainError
	if errors.As(err, &ce) {
		switch ce.Op {
		case "no-ds-published":
			return refuse(statusErrNoDSPublished)
		case "weak-ds-digest":
			return refuse(statusErrWeakDSDigest)
		case "key-mismatch":
			// Often the DS of the zone's current host, not an attack.
			return refuse(statusErrUnknownSigner)
		}
	}
	return refuse("")
}

// authenticate finds the key that signed the message. rollover is set when
// that is a new KSK presented to a zone pinned to another one.
func (u *update) authenticate(zk *ZoneKeys, pinned bool) (signer *dns.DNSKEY, role KeyRole, rollover bool, bad *verdict) {
	if pinned {
		for _, auth := range zk.Authenticators() {
			if VerifySIG0(u.raw, auth.DNSKEY) == nil {
				return auth.DNSKEY, auth.Role, false, nil
			}
		}
	}

	var ksks []*dns.DNSKEY
	for _, k := range addedDNSKEYs(u.r.Ns, u.zone) {
		if k.Flags&dns.SEP != 0 && !containsKey(ksks, k) {
			ksks = append(ksks, k)
		}
	}
	if !pinned {
		switch len(ksks) {
		case 0:
			return nil, 0, false, refuse(statusErrFirstContactNeedsKSK)
		case 1:
		default:
			return nil, 0, false, formErr("more than one KSK in an onboarding message")
		}
	} else if len(ksks) != 1 || sameKey(ksks[0], zk.KSK.DNSKEY) {
		return nil, 0, false, refuse("")
	}
	candidate := ksks[0]
	if !algorithmMeetsFloor(candidate.Algorithm) {
		return nil, 0, false, refuse(statusErrWeakAlgorithm)
	}
	if err := VerifySIG0(u.raw, candidate); err != nil {
		log.Debugf("update for %s: SIG(0) verification failed: %v", u.zone, err)
		return nil, 0, false, refuse("")
	}
	return candidate, RoleKSK, pinned, nil
}

// process runs §6.1 steps 4 to 14 with the zone's lock held. A non-nil key
// means it stopped, having changed nothing, because the chain-of-trust
// check for that key has to run first.
func (u *update) process() (verdict, *dns.DNSKEY) {
	s, r, zone := u.s, u.r, u.zone
	done := func(v *verdict) (verdict, *dns.DNSKEY) { return *v, nil }

	// Step 4: authenticate.
	zk, pinned := s.Keys.Get(zone)
	signer, role, isRollover, bad := u.authenticate(zk, pinned)
	if bad != nil {
		return done(bad)
	}
	isCandidate := !pinned || isRollover
	tag := signer.KeyTag()
	u.keyTag, u.keyRole, u.registered = &tag, role.String(), !isCandidate
	if isCandidate { // until the message is accepted
		u.keyRole = roleCandidate
	}
	sig0 := isSig0(r)
	if sig0 == nil {
		return done(formErr("")) // can't happen once VerifySIG0 succeeded
	}
	if !strings.EqualFold(sig0.SignerName, dns.Fqdn(zone)) {
		return done(refuse(""))
	}
	if lifetime := time.Duration(sig0.Expiration-sig0.Inception) * time.Second; lifetime > s.maxSIG0Lifetime() {
		return done(refuse(statusErrSIG0LifetimeTooLong))
	}
	if rcode, err := Prescan(zone, r.Answer, r.Ns, dns.ClassINET); err != nil {
		return done(&verdict{rcode: rcode, detail: err.Error()})
	}

	// Step 5: classify.
	prereqs, claimedVersion, versionPresent, err := splitVersionPrereq(r.Answer, zone)
	if err != nil {
		return done(formErr(err.Error()))
	}
	d, err := splitDirectives(r.Ns, zone)
	if err != nil {
		return done(formErr(err.Error()))
	}
	ops := d.rest
	touchesKeys := touchesDNSKEY(ops, zone)
	isContent := containsAPEXSOA(ops, zone)
	isControl := isCandidate || d.decommission || touchesKeys || d.contact != nil || d.cancelRollover
	u.control = isControl
	if bad := checkKinds(d, zone, pinned, isRollover, touchesKeys, isContent, isControl); bad != nil {
		return done(bad)
	}
	if role != RoleKSK && isControl {
		if d.decommission {
			return done(refuse(statusErrDecommissionRequiresKSK))
		}
		return done(refuse(statusErrRequiresKSK))
	}
	if isContent && d.segment == nil {
		if err := checkZoneContent(ops, zone, dns.ClassINET); err != nil {
			return done(&verdict{dns.RcodeRefused, statusErrInvalidZoneContent, err.Error()})
		}
	}

	// Step 6: version. Required of every control change, and of content
	// pushes until there is a SOA serial to order them by.
	var servedSOA *dns.SOA
	served, haveZone := s.Store.Get(zone)
	if haveZone {
		servedSOA = served.SOA()
	}
	version := s.Versions.Get(zone)
	if !s.SkipVersionCheck {
		if !versionPresent && (isControl || servedSOA == nil) {
			return done(refuse(statusErrVersionRequired))
		}
		if versionPresent && claimedVersion != version {
			return done(&verdict{rcode: dns.RcodeNXRrset, status: statusErrStaleVersion})
		}
	}

	if d.segment != nil {
		if servedSOA != nil && !serialGreater(d.segment.serial, servedSOA.Serial) {
			return done(refuse(statusErrStaleSerial))
		}
		push, bad := s.Segments.Add(zone, tag, *d.segment, ops, prereqs, len(u.raw))
		if bad != nil {
			return done(bad)
		}
		ops, prereqs, isContent = push.ops, push.prereqs, true
		if soa := apexSOA(ops, zone); soa == nil || soa.Serial != d.segment.serial {
			return done(formErr("the segments' SOA serial is not the announced one"))
		}
		if err := checkZoneContent(ops, zone, dns.ClassINET); err != nil {
			return done(&verdict{dns.RcodeRefused, statusErrInvalidZoneContent, err.Error()})
		}
	}

	// Step 7: the DNSKEY RRset this leaves behind.
	kskAfter := signer
	if !isCandidate {
		kskAfter = zk.KSK.DNSKEY
	}
	var keyChange *KeyChange
	if touchesKeys {
		var current []dns.RR
		if haveZone {
			current = served.Lookup(dns.Fqdn(zone), dns.TypeDNSKEY)
		}
		if keyChange, bad = planKeyChange(zone, current, ops, zk, kskAfter, isRollover); bad != nil {
			return done(bad)
		}
	}
	if isCandidate {
		if keyChange == nil {
			return done(formErr("no DNSKEY RRset")) // can't happen: the candidate comes from it
		}
		keyChange.PinKSK = signer
	}

	// Step 8: a registered key uses the zone's own quota. A key nobody
	// vouched for yet must not: it needs a transport with a validated
	// source address, and the chain-of-trust check.
	if isCandidate {
		if !connectionOriented(u.ctx, u.w) {
			return done(refuse(statusErrTransportNotAllowed))
		}
		if !s.InsecureSkipChainValidation && (u.proven == nil || !sameKey(u.proven, signer)) {
			return verdict{}, signer
		}
	} else if s.RateLimiter != nil && !s.RateLimiter.AllowPush(zone, isContent, isControl) {
		return done(refuse(statusErrQuotaExceeded))
	}

	// Step 9: prerequisites.
	if !haveZone {
		served = NewZoneData(zone)
	}
	if rcode, status, err := EvaluatePrerequisites(served, prereqs, dns.ClassINET); err != nil {
		return done(&verdict{rcode, status, err.Error()})
	}

	if d.decommission {
		return done(u.decommission(version + 1))
	}

	// Step 10: serial.
	if isContent && servedSOA != nil {
		if pushed := apexSOA(ops, zone); !serialGreater(pushed.Serial, servedSOA.Serial) {
			return done(refuse(statusErrStaleSerial))
		}
	}

	// Step 11: signatures, over what will be served.
	coSigned := false
	if isRollover {
		if ops, coSigned, err = stripKSKCoSignature(ops, zone, zk.KSK.DNSKEY); err != nil {
			return done(signatureVerdict("", err))
		}
	}
	contentSigners := []*dns.DNSKEY{kskAfter}
	if pinned && !isRollover {
		// Keys registered before this message that it doesn't retire.
		for _, zsk := range zk.ZSKs {
			if keyChange == nil || !containsTag(keyChange.RetireZSKs, zsk.KeyTag()) {
				contentSigners = append(contentSigners, zsk.DNSKEY)
			}
		}
	}
	if status, err := VerifySignedRRsetsSplit(contentSigners, []*dns.DNSKEY{kskAfter}, ops, dns.ClassINET, time.Now()); err != nil {
		return done(signatureVerdict(status, err))
	}
	if isContent {
		if err := checkDenialChain(ops, zone, dns.ClassINET); err != nil {
			return done(&verdict{dns.RcodeRefused, statusErrInvalidZoneContent, err.Error()})
		}
	}

	// Step 12: hold-down.
	if isRollover && !coSigned && s.RolloverHoldDown > 0 {
		if bad := u.holdDown(signer); bad != nil {
			return done(bad)
		}
	}
	if isCandidate && s.RateLimiter != nil && !s.RateLimiter.AllowPush(zone, isContent, true) {
		return done(refuse(statusErrQuotaExceeded))
	}

	if isCandidate {
		u.keyRole = RoleKSK.String() // proven, and about to be pinned
	}

	// Step 13: persist first, so a failed write changes nothing at all.
	var newVersion *uint64
	if isControl {
		v := version + 1
		newVersion = &v
	}
	if s.DB != nil {
		if err := s.DB.CommitUpdateWithVersion(zone, newVersion, keyChange, ops, dns.ClassINET, d.contact); err != nil {
			log.Errorf("update for %s: committing: %v", zone, err)
			return verdict{rcode: dns.RcodeServerFailure}, nil
		}
	}
	z := s.Store.GetOrCreate(zone)
	if isContent {
		err = z.PurgeContentAndApply(ops, dns.ClassINET)
	} else {
		err = ApplyUpdateOps(z, ops, dns.ClassINET)
	}
	if err != nil {
		log.Errorf("update for %s: applying: %v", zone, err) // can't happen: Prescan accepted every op
		return verdict{rcode: dns.RcodeServerFailure}, nil
	}

	// Step 14: key and control state.
	if keyChange != nil {
		s.Keys.Apply(zone, keyChange)
	}
	if newVersion != nil {
		s.Versions.Set(zone, *newVersion)
		s.Pending.Clear(zone)
	}
	s.Segments.Drop(zone)
	if d.contact != nil && s.Contacts != nil {
		s.Contacts.Set(zone, d.contact.Addresses)
	}
	switch {
	case !pinned:
		log.Infof("update for %s: onboarded and pinned to KSK key tag %d", zone, tag)
	case isRollover:
		log.Infof("update for %s: KSK rolled over, now pinned to key tag %d (was %d)", zone, tag, zk.KSK.KeyTag())
	case touchesKeys:
		log.Infof("update for %s: DNSKEY RRset updated (%d ZSK(s) added, %d retired)", zone, len(keyChange.AddZSKs), len(keyChange.RetireZSKs))
	}
	return verdict{rcode: dns.RcodeSuccess}, nil
}

// checkKinds refuses messages that are none of the §5.2 kinds, or a
// combination of them that isn't allowed.
func checkKinds(d *directives, zone string, pinned, isRollover, touchesKeys, isContent, isControl bool) *verdict {
	ops := d.rest
	switch {
	case d.decommission:
		if len(ops) > 0 || d.contact != nil || d.cancelRollover || d.segment != nil {
			return formErr("a decommission can't be combined with anything else")
		}
		return nil
	case d.segment != nil:
		if isControl {
			return formErr("a segment carries content only")
		}
		for _, rr := range ops {
			if rr.Header().Class != dns.ClassINET {
				return formErr("a content push deletes nothing")
			}
		}
		return nil
	case d.cancelRollover && (isRollover || !pinned || isContent):
		return formErr("a rollover cancellation can only be combined with a key or contact update")
	case isRollover && (isContent || d.contact != nil):
		return formErr("a KSK rollover can't be combined with other changes")
	case d.contact != nil && isContent && pinned && !touchesKeys:
		return formErr("a contact update can't be combined with a content push")
	case len(ops) == 0 && !isControl:
		return formErr("no operation of any message kind")
	case isContent && hasNonDNSKEYDeletes(ops):
		return formErr("a content push deletes nothing but DNSKEYs")
	case !isContent && changesServedContent(ops, zone):
		return refuse(statusErrFullZoneRequired)
	}
	return nil
}

// planKeyChange works out what an update touching the DNSKEY RRset does to
// the zone's registered keys. The message must carry the resulting RRset
// complete (§6.2: that is what its RRSIG is checked over), and it must hold
// ksk as its only KSK. A rollover changes nothing but the KSK.
func planKeyChange(zone string, current, ops []dns.RR, zk *ZoneKeys, ksk *dns.DNSKEY, isRollover bool) (*KeyChange, *verdict) {
	mismatch := func(format string, args ...any) *verdict {
		return &verdict{dns.RcodeRefused, statusErrDNSKEYSetMismatch, fmt.Sprintf(format, args...)}
	}
	after := addedDNSKEYs(ops, zone)
	if !sameKeySet(after, resultingDNSKEYSet(current, ops, zone)) {
		return nil, mismatch("the message doesn't carry the complete resulting DNSKEY RRset")
	}
	if !containsKey(after, ksk) {
		return nil, mismatch("the resulting DNSKEY RRset lacks the zone's KSK")
	}
	var registered []*ManagedKey
	if zk != nil {
		registered = zk.ZSKs
	}
	change := &KeyChange{}
	tags := map[uint16]*dns.DNSKEY{}
	for _, k := range after {
		if k.Flags&^dns.SEP != dns.ZONE || k.Protocol != 3 {
			return nil, mismatch("key tag %d is not a usable zone key (flags %d, protocol %d)", k.KeyTag(), k.Flags, k.Protocol)
		}
		if other, dup := tags[k.KeyTag()]; dup {
			if sameKey(other, k) {
				continue
			}
			return nil, mismatch("two keys share key tag %d; generate another one", k.KeyTag())
		}
		tags[k.KeyTag()] = k
		if sameKey(k, ksk) {
			continue
		}
		if k.Flags&dns.SEP != 0 {
			return nil, mismatch("the resulting DNSKEY RRset has a second KSK (key tag %d)", k.KeyTag())
		}
		if !registeredKey(registered, k) {
			if !algorithmMeetsFloor(k.Algorithm) {
				return nil, refuse(statusErrWeakAlgorithm)
			}
			change.AddZSKs = append(change.AddZSKs, &ManagedKey{DNSKEY: k, Role: RoleZSK, CanAuthenticateTx: true})
		}
	}
	for _, zsk := range registered {
		if !containsKey(after, zsk.DNSKEY) {
			change.RetireZSKs = append(change.RetireZSKs, zsk.KeyTag())
		}
	}
	if isRollover && len(change.AddZSKs)+len(change.RetireZSKs) > 0 {
		return nil, mismatch("a KSK rollover keeps the registered ZSKs as they are")
	}
	return change, nil
}

func registeredKey(keys []*ManagedKey, k *dns.DNSKEY) bool {
	for _, m := range keys {
		if sameKey(m.DNSKEY, k) {
			return true
		}
	}
	return false
}

func containsTag(tags []uint16, tag uint16) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func signatureVerdict(status string, err error) *verdict {
	if errors.Is(err, errExpiredSignature) {
		status = statusErrExpiredSignature
	}
	if status == "" {
		status = statusErrSigInvalid
	}
	return &verdict{dns.RcodeRefused, status, strings.TrimPrefix(err.Error(), "sazu: ")}
}

// holdDown applies §8.2 to a rollover the old KSK didn't co-sign: the first
// attempt is recorded as pending, and it passes only once the hold-down has
// run since then.
func (u *update) holdDown(ksk *dns.DNSKEY) *verdict {
	s, now := u.s, u.s.timeNow()
	pending, ok := s.Pending.Get(u.zone)
	if !ok || !sameKey(pending.KSK, ksk) {
		pending = PendingRollover{KSK: ksk, RequestedAt: now}
		if s.DB != nil {
			if err := s.DB.SetPendingRollover(u.zone, pending); err != nil {
				log.Errorf("update for %s: %v", u.zone, err)
				return &verdict{rcode: dns.RcodeServerFailure}
			}
		}
		s.Pending.Set(u.zone, pending)
		log.Warningf("update for %s: KSK rollover to key tag %d not co-signed by the current KSK; pending until %s",
			u.zone, ksk.KeyTag(), now.Add(s.RolloverHoldDown).UTC().Format(time.RFC3339))
	}
	if notBefore := pending.RequestedAt.Add(s.RolloverHoldDown); now.Before(notBefore) {
		return &verdict{dns.RcodeRefused, statusErrRolloverPending, "not before " + notBefore.UTC().Format(time.RFC3339)}
	}
	return nil
}

// decommission removes everything about the zone but its version.
func (u *update) decommission(version uint64) *verdict {
	s, zone := u.s, u.zone
	if s.DB != nil {
		if err := s.DB.DeleteZoneWithVersion(zone, version); err != nil {
			log.Errorf("update for %s: deleting: %v", zone, err)
			return &verdict{rcode: dns.RcodeServerFailure}
		}
	}
	s.Versions.Set(zone, version)
	s.Pending.Clear(zone)
	s.Segments.Drop(zone)
	s.Store.DeleteZone(zone)
	s.Keys.DeleteZone(zone)
	if s.Contacts != nil {
		s.Contacts.Set(zone, nil)
	}
	log.Infof("update for %s: decommissioned", zone)
	return &verdict{rcode: dns.RcodeSuccess}
}
