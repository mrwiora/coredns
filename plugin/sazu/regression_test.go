package sazu

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func newUpdate() *dns.Msg {
	m := new(dns.Msg)
	m.SetUpdate("example.org.")
	return m
}

func expectOK(t *testing.T, what string, resp *dns.Msg) {
	t.Helper()
	if resp.Rcode != dns.RcodeSuccess {
		status, detail, _ := ResponseStatus(resp)
		t.Fatalf("%s: %s %s %s, want NOERROR", what, dns.RcodeToString[resp.Rcode], status, detail)
	}
}

// TestUnprovenKeysCantUseUpTheQuota: §11.2's quotas belong to the zone's
// owner. Messages signed by keys nothing vouches for leave them alone,
// whatever they carry and however they arrive.
func TestUnprovenKeysCantUseUpTheQuota(t *testing.T) {
	s := newVersionedTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, zsk, zskPriv := onboardVersioned(t, addr)
	s.InsecureSkipChainValidation = false
	s.Validator = fakeValidator{err: &ChainError{Op: "key-mismatch", Msg: "x"}}
	s.RateLimiter = NewRateLimiter(1, 1)
	s.ChainLimiter = NewChainLimiter(2)

	for i := range 4 {
		attacker, attackerPriv, err := GenerateEd25519Key("example.org.", true)
		if err != nil {
			t.Fatal(err)
		}
		m, err := BuildKSKRolloverPush("example.org.", currentDNSKEYs(t, addr), ksk, attacker, attackerPriv)
		if err != nil {
			t.Fatal(err)
		}
		wire := signNow(t, withVersion(m, "example.org.", 1), attacker, attackerPriv)
		expectRefusedWith(t, "attacker over UDP", sendRawUDP(t, addr, wire), dns.RcodeRefused, statusErrTransportNotAllowed)
		want := statusErrUnknownSigner
		if i >= 2 {
			want = statusErrRateLimited // the ChainLimiter
		}
		expectRefusedWith(t, "attacker over TCP", sendRaw(t, addr, wire), dns.RcodeRefused, want)
	}

	push, err := buildContentPushNS("example.org.", testSOA(10), nil, zsk, zskPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "owner's content push", sendRaw(t, addr, signNow(t, withVersion(push, "example.org.", 1), zsk, zskPriv)))
	cancel := withVersion(BuildCancelRolloverPush("example.org."), "example.org.", 1)
	resp := sendRaw(t, addr, signNow(t, cancel, ksk, kskPriv))
	if status, _ := diagnosticStatus(resp); status == statusErrQuotaExceeded {
		t.Fatal("owner's cancel-rollover was refused for a quota it never used")
	}
}

// TestReplacingAZSKInOneMessageRemovesTheOldOne: a DNSKEY change that adds
// and removes ZSKs does both, not just the first.
func TestReplacingAZSKInOneMessageRemovesTheOldOne(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, oldZSK, oldPriv := onboardKSKAndZSK(t, addr)
	newZSK, newPriv, err := GenerateEd25519Key("example.org.", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := buildDNSKEYRRsetPush("example.org.", currentDNSKEYs(t, addr), []*dns.DNSKEY{ksk, newZSK}, ksk, kskPriv)
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "replacing the ZSK", sendRaw(t, addr, signNow(t, m, ksk, kskPriv)))
	for _, k := range currentDNSKEYs(t, addr) {
		if k.PublicKey == oldZSK.PublicKey {
			t.Fatal("the removed ZSK is still served")
		}
	}
	if resp := contentPush(t, addr, "example.org.", nil, oldZSK, oldPriv, oldZSK, oldPriv); resp.Rcode == dns.RcodeSuccess {
		t.Fatal("the removed ZSK can still push content")
	}
	expectOK(t, "push by the new ZSK", contentPush(t, addr, "example.org.", nil, newZSK, newPriv, newZSK, newPriv))
}

// TestOnboardingWithSeveralZSKs: any number of ZSKs may come at once.
func TestOnboardingWithSeveralZSKs(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, _ := GenerateEd25519Key("example.org.", true)
	z1, _, _ := GenerateEd25519Key("example.org.", false)
	z2, p2, _ := GenerateEd25519Key("example.org.", false)
	m, err := buildDNSKEYRRsetPush("example.org.", nil, []*dns.DNSKEY{ksk, z1, z2}, ksk, kskPriv)
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "onboarding", sendRaw(t, addr, signNow(t, m, ksk, kskPriv)))
	expectOK(t, "push by the second ZSK", contentPush(t, addr, "example.org.", nil, z2, p2, z2, p2))
}

// TestRenewKeysReplacesTheSignature: the KSK can sign the unchanged DNSKEY
// RRset again (§8.1), which is the only way to keep that signature valid.
func TestRenewKeysReplacesTheSignature(t *testing.T) {
	s := newVersionedTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, zsk, zskPriv := onboardVersioned(t, addr)
	expiry := func() (last uint32, n int) {
		for _, sig := range records[*dns.RRSIG](queryDO(t, addr, "example.org.", dns.TypeDNSKEY).Answer) {
			last, n = max(last, sig.Expiration), n+1
		}
		return last, n
	}
	before, _ := expiry()
	m, err := BuildRenewKeysPush("example.org.", currentDNSKEYs(t, addr), ksk, kskPriv, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "renewing", sendRaw(t, addr, signNow(t, withVersion(m, "example.org.", 1), ksk, kskPriv)))
	after, n := expiry()
	if after <= before || n != 1 {
		t.Fatalf("expected one RRSIG(DNSKEY) that expires later than %d, got %d with the last at %d", before, n, after)
	}
	push, err := buildContentPushNS("example.org.", testSOA(1), nil, zsk, zskPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "push by the still registered ZSK", sendRaw(t, addr, signNow(t, withVersion(push, "example.org.", 2), zsk, zskPriv)))
}

// TestZoneContentRules: §5.3's checks on what a content push carries.
func TestZoneContentRules(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	soa, www := testSOA(100), testA("www.example.org.", net.IPv4(203, 0, 113, 1))
	base := []dns.RR{soa, apexNS("example.org."), www}
	nsec := BuildNSECChain(soa, base)

	for _, tc := range []struct {
		name string
		rrs  []dns.RR
	}{
		{"no NSEC or NSEC3 chain", base},
		{"incomplete NSEC chain", append(append([]dns.RR{}, base...), nsec[:1]...)},
		{"two apex SOAs", append(append([]dns.RR{testSOA(50)}, base...), nsec...)},
		{"no apex NS", append([]dns.RR{soa, www}, BuildNSECChain(soa, []dns.RR{soa, www})...)},
		{"DS at the apex", append(append([]dns.RR{mustRR(t, "example.org. 300 IN DS 1 15 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")}, base...), nsec...)},
		{"stray name missing from the chain", append(append([]dns.RR{testA("extra.example.org.", net.IPv4(203, 0, 113, 2))}, base...), nsec...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			signed, err := SignZoneContentSplit(tc.rrs, nil, nil, zsk, zskPriv, now.Add(-time.Hour), now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			m := newUpdate()
			m.Insert(signed)
			expectRefusedWith(t, tc.name, sendRaw(t, addr, signNow(t, m, zsk, zskPriv)), dns.RcodeRefused, statusErrInvalidZoneContent)
		})
	}
}

// TestDenialRecordsCantBeChangedAlone: without a whole new zone, a ZSK can't
// take the denial-of-existence chain away.
func TestDenialRecordsCantBeChangedAlone(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	m, err := BuildContentPushNSEC3("example.org.", testSOA(1), lookupZoneRecords(), zsk, zskPriv, nil, NSEC3Options{})
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "content push", sendRaw(t, addr, signNow(t, m, zsk, zskPriv)))
	del := newUpdate()
	del.RemoveRRset([]dns.RR{&dns.NSEC3PARAM{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeNSEC3PARAM, Class: dns.ClassINET}}})
	if resp := sendRaw(t, addr, signNow(t, del, zsk, zskPriv)); resp.Rcode == dns.RcodeSuccess {
		t.Fatal("deleting NSEC3PARAM alone was accepted")
	}
	if len(records[*dns.NSEC3](queryDO(t, addr, "nx.example.org.", dns.TypeA).Ns)) == 0 {
		t.Fatal("NXDOMAIN no longer carries a proof")
	}
}

// TestOptOutProofs: names an opt-out chain leaves out still get a proof
// (RFC 5155 §7.2): the closest encloser that is in it, and an opt-out span.
func TestOptOutProofs(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	m, err := BuildContentPushNSEC3("example.org.", testSOA(1), lookupZoneRecords(), zsk, zskPriv, nil, NSEC3Options{OptOut: true})
	if err != nil {
		t.Fatal(err)
	}
	expectOK(t, "opt-out push", sendRaw(t, addr, signNow(t, m, zsk, zskPriv)))
	param := &dns.NSEC3PARAM{Hash: dns.SHA1}
	for _, q := range []struct {
		name  string
		qtype uint16
	}{{"x.sub.example.org.", dns.TypeA}, {"sub.example.org.", dns.TypeDS}} {
		proof := records[*dns.NSEC3](queryDO(t, addr, q.name, q.qtype).Ns)
		matched, covered := false, false
		for _, n := range proof {
			matched = matched || n.Match("example.org.")
			covered = covered || n.Cover("sub.example.org.") && n.Flags&1 == 1
		}
		if !matched || !covered {
			t.Fatalf("%s/%s: closest encloser matched=%v, opt-out span covering sub=%v (hash %s): %v", q.name, dns.TypeToString[q.qtype],
				matched, covered, NSEC3Hash("sub.example.org.", param), proof)
		}
	}
}

// TestExtraSignaturesMustBeValidToo: an expired RRSIG next to a valid one
// used to be stored, and could be the one served.
func TestExtraSignaturesMustBeValidToo(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	soa := testSOA(1)
	m, err := buildContentPushNS("example.org.", soa, nil, zsk, zskPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expired, err := signOneRRset([]dns.RR{soa}, zsk, zskPriv, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	m.Insert([]dns.RR{expired})
	expectRefusedWith(t, "valid and expired RRSIG", sendRaw(t, addr, signNow(t, m, zsk, zskPriv)), dns.RcodeRefused, statusErrExpiredSignature)
}

// TestKindsThatCantBeCombined: §5.2.
func TestKindsThatCantBeCombined(t *testing.T) {
	s, _ := newHoldDownTestSazu(t)
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, _, _ := onboardKSKAndZSK(t, addr)
	contact, err := BuildContactOp("example.org.", []string{"mailto:a@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	newKSK, newPriv, err := GenerateEd25519Key("example.org.", true)
	if err != nil {
		t.Fatal(err)
	}

	decommission := BuildDecommissionPush("example.org.")
	decommission.Insert([]dns.RR{contact})
	if resp := sendRaw(t, addr, signNow(t, decommission, ksk, kskPriv)); resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("decommission with a contact: %s, want FORMERR", dns.RcodeToString[resp.Rcode])
	}
	rollover, err := BuildKSKRolloverPushCoSigned("example.org.", currentDNSKEYs(t, addr), ksk, kskPriv, newKSK, newPriv)
	if err != nil {
		t.Fatal(err)
	}
	rollover.Insert([]dns.RR{contact})
	if resp := sendRaw(t, addr, signNow(t, rollover, newKSK, newPriv)); resp.Rcode != dns.RcodeFormatError {
		t.Fatalf("rollover with a contact: %s, want FORMERR", dns.RcodeToString[resp.Rcode])
	}
	for _, rr := range []string{"_sazu-contact.example.org. 0 IN A 192.0.2.1", "_sazu-version.example.org. 0 IN TXT 9"} {
		m := newUpdate()
		m.Insert([]dns.RR{mustRR(t, rr)})
		if resp := sendRaw(t, addr, signNow(t, m, ksk, kskPriv)); resp.Rcode != dns.RcodeFormatError {
			t.Fatalf("%s: %s, want FORMERR", rr, dns.RcodeToString[resp.Rcode])
		}
	}
}

// TestDecommissionHonoursPrerequisitesAndQuota: it is an update like others.
func TestDecommissionHonoursPrerequisitesAndQuota(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	ksk, kskPriv, _, _ := onboardKSKAndZSK(t, addr)
	m := BuildDecommissionPush("example.org.")
	m.NameUsed([]dns.RR{mustRR(t, "nope.example.org. 0 IN A 192.0.2.1")})
	if resp := sendRaw(t, addr, signNow(t, m, ksk, kskPriv)); resp.Rcode != dns.RcodeNameError {
		t.Fatalf("with a failing prerequisite: %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	s.RateLimiter = NewRateLimiter(5, 0)
	expectRefusedWith(t, "over quota", sendRaw(t, addr, signNow(t, BuildDecommissionPush("example.org."), ksk, kskPriv)), dns.RcodeRefused, statusErrQuotaExceeded)
	if _, ok := s.Keys.Get("example.org."); !ok {
		t.Fatal("the zone is gone")
	}
}

// TestValuePrerequisiteComparesTheWholeRRset: RFC 2136 §3.2.3.
func TestValuePrerequisiteComparesTheWholeRRset(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	a, b := testA("w.example.org.", net.IPv4(192, 0, 2, 1)), testA("w.example.org.", net.IPv4(192, 0, 2, 2))
	expectOK(t, "content push", contentPush(t, addr, "example.org.", []dns.RR{a, b}, zsk, zskPriv, zsk, zskPriv))
	push := func(used ...dns.RR) *dns.Msg {
		m, err := buildContentPushNS("example.org.", testSOA(testSerialCounter+1000), []dns.RR{a, b}, zsk, zskPriv, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, rr := range used {
			m.Used([]dns.RR{dns.Copy(rr)}) // Used changes what it is given
		}
		return sendRaw(t, addr, signNow(t, m, zsk, zskPriv))
	}
	if resp := push(a); resp.Rcode != dns.RcodeNXRrset {
		t.Fatalf("one of two records: %s, want NXRRSET (%v)", dns.RcodeToString[resp.Rcode], resp.Extra)
	}
	expectOK(t, "both records", push(b, a))
}

// TestAnswerEdgeCases: AA after a CNAME into a delegation, and DNAME targets.
func TestAnswerEdgeCases(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	a63 := strings.Repeat("a", 63)
	rrs := append(lookupZoneRecords(),
		mustRR(t, "toroot.example.org. 300 IN DNAME ."),
		mustRR(t, "c.example.org. 300 IN CNAME h.sub.example.org."),
		mustRR(t, "long.example.org. 300 IN DNAME "+a63+"."+a63+"."+a63+".net."))
	expectOK(t, "content push", contentPush(t, addr, "example.org.", rrs, zsk, zskPriv, zsk, zskPriv))

	if r := query(t, addr, "c.example.org.", dns.TypeA); !r.Authoritative || len(r.Answer) != 1 {
		t.Fatalf("CNAME into a delegation: AA=%v, answer %v", r.Authoritative, r.Answer)
	}
	if r := query(t, addr, "h.sub.example.org.", dns.TypeA); r.Authoritative {
		t.Fatal("a plain referral must not be authoritative")
	}
	r := query(t, addr, "x.toroot.example.org.", dns.TypeA)
	if c := records[*dns.CNAME](r.Answer); len(c) != 1 || c[0].Target != "x." {
		t.Fatalf("DNAME to the root: %v", r.Answer)
	}
	r = query(t, addr, a63+"."+a63+".long.example.org.", dns.TypeA)
	if r.Rcode != dns.RcodeYXDomain || len(records[*dns.DNAME](r.Answer)) != 1 {
		t.Fatalf("overlong DNAME target: %s %v, want YXDOMAIN with the DNAME", dns.RcodeToString[r.Rcode], r.Answer)
	}
}

// TestLookupIndexFollowsUpdates: the index answering relies on is rebuilt
// after every change.
func TestLookupIndexFollowsUpdates(t *testing.T) {
	s := newTestSazu("example.org.")
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	for _, name := range []string{"one.example.org.", "two.example.org."} {
		expectOK(t, "content push", contentPush(t, addr, "example.org.", []dns.RR{testA(name, net.IPv4(192, 0, 2, 1))}, zsk, zskPriv, zsk, zskPriv))
		if r := query(t, addr, name, dns.TypeA); len(r.Answer) != 1 {
			t.Fatalf("%s: %v", name, r)
		}
	}
	if r := query(t, addr, "one.example.org.", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("a name the last push dropped: %s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
	}
}

// TestSegmentedPush: §5.4.
func TestSegmentedPush(t *testing.T) {
	s := newTestSazu("example.org.")
	s.Segments = NewSegmentStore(DefaultMaxZoneSize)
	s.RateLimiter = NewRateLimiter(1, 50)
	addr := serveThroughRealServer(t, s)
	_, _, zsk, zskPriv := onboardKSKAndZSK(t, addr)
	var rrs []dns.RR
	for i := range 600 {
		rrs = append(rrs, testA("h"+strings.Repeat("x", i%50)+string(rune('a'+i%26))+string(rune('a'+i/26))+".example.org.", net.IPv4(192, 0, 2, 1)))
	}
	push := func(serial uint32) []*dns.Msg {
		t.Helper()
		m, err := buildContentPushNS("example.org.", testSOA(serial), rrs, zsk, zskPriv, nil)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := SplitContentPush(m)
		if err != nil || len(msgs) < 3 {
			t.Fatalf("expected at least 3 segments, got %d, %v", len(msgs), err)
		}
		return msgs
	}
	send := func(m *dns.Msg) *dns.Msg { return sendRaw(t, addr, signNow(t, m, zsk, zskPriv)) }
	stored := func(what string, resp *dns.Msg) {
		t.Helper()
		if status, _ := diagnosticStatus(resp); resp.Rcode != dns.RcodeSuccess || status != StatusSegmentStored {
			t.Fatalf("%s: %s %s, want NOERROR %s", what, dns.RcodeToString[resp.Rcode], status, StatusSegmentStored)
		}
	}
	first, second := push(5), push(6)
	stored("first segment", send(first[0]))
	if r := query(t, addr, "example.org.", dns.TypeSOA); len(r.Answer) != 0 {
		t.Fatal("something is served before the push is complete")
	}
	stored("segment of a newer push", send(second[1])) // any order
	expectRefusedWith(t, "segment of the older push", send(first[1]), dns.RcodeRefused, statusErrStaleSerial)
	for i, m := range second {
		if i == 1 {
			continue
		}
		resp := send(m)
		if i < len(second)-1 {
			stored("segment", resp)
			continue
		}
		expectOK(t, "last segment", resp)
		if status, _ := diagnosticStatus(resp); status != "" {
			t.Fatalf("last segment: status %s", status)
		}
	}
	if soa := records[*dns.SOA](query(t, addr, "example.org.", dns.TypeSOA).Answer); len(soa) != 1 || soa[0].Serial != 6 {
		t.Fatalf("expected serial 6 served, got %v", soa)
	}

	// The whole push counted once: the quota of 1 is used up now, not before.
	msgs := push(7)
	for i, m := range msgs {
		resp := send(m)
		if i == len(msgs)-1 {
			expectRefusedWith(t, "second push of the day", resp, dns.RcodeRefused, statusErrQuotaExceeded)
		}
	}

	s.Segments = NewSegmentStore(100000)
	s.RateLimiter = nil
	msgs = push(8)
	stored("within the limit", send(msgs[0]))
	expectRefusedWith(t, "above the limit", send(msgs[1]), dns.RcodeRefused, statusErrZoneTooLarge)
}

// TestAnchorFileIsReadAgain: a changed trust anchor file needs no restart,
// and a broken one doesn't lose the anchors.
func TestAnchorFileIsReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.ds")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := strings.Repeat("AB", 32)
	write(". IN DS 1 15 2 " + digest + "\n")
	f, err := OpenAnchorFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(". IN DS 2 15 2 " + digest + "\n")
	if a := f.Anchors(); len(a) != 1 || a[0].KeyTag != 2 {
		t.Fatalf("expected the new anchor, got %+v", a)
	}
	write("not a DS record")
	if a := f.Anchors(); len(a) != 1 || a[0].KeyTag != 2 {
		t.Fatalf("expected the last good anchor to stay, got %+v", a)
	}
}

// TestHeldRolloverIsAuditedAsCandidate: a key that only matches a DS, which a
// registrar account is enough for, must not look like the zone's KSK.
func TestHeldRolloverIsAuditedAsCandidate(t *testing.T) {
	s, _ := newHoldDownTestSazu(t)
	s.DB = openTestDB(t)
	addr := serveThroughRealServer(t, s)
	ksk, _, _, _ := onboardKSKAndZSK(t, addr)
	newKSK, newPriv, err := GenerateEd25519Key("example.org.", true)
	if err != nil {
		t.Fatal(err)
	}
	expectRefusedWith(t, "rollover", rolloverKSK(t, addr, ksk, newKSK, newPriv), dns.RcodeRefused, statusErrRolloverPending)
	entries, err := s.DB.RecentTransactions("example.org.", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Status == statusErrRolloverPending && e.KeyRole != roleCandidate || e.Rcode == "NOERROR" && (e.KeyRole != "KSK" || len(e.Message) == 0) {
			t.Errorf("unexpected entry: %s %s by %s, %d bytes kept", e.Rcode, e.Status, e.KeyRole, len(e.Message))
		}
	}
	if len(entries) != 2 {
		t.Errorf("%d entries, want 2", len(entries))
	}
}
