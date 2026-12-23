package sazu

import (
	"crypto"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeZone is one zone of a small DNS hierarchy, on a name server of its own.
type fakeZone struct {
	name   string
	key    *dns.DNSKEY
	signer crypto.Signer
	rrs    []dns.RR
	broken bool // answers REFUSED
}

// ServeDNS answers authoritatively, with signatures, or with a referral.
func (z *fakeZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	defer func() { _ = w.WriteMsg(m) }()
	if z.broken {
		m.Rcode = dns.RcodeRefused
		return
	}
	for _, rr := range z.rrs {
		cut := rr.Header().Name
		if rr.Header().Rrtype != dns.TypeNS || !dns.IsSubDomain(cut, q.Name) || cut == q.Name && q.Qtype == dns.TypeDS {
			continue
		}
		m.Ns = append(m.Ns, rr)
		for _, glue := range z.rrs {
			if glue.Header().Name == rr.(*dns.NS).Ns {
				m.Extra = append(m.Extra, glue)
			}
		}
	}
	if len(m.Ns) > 0 {
		return
	}
	m.Authoritative = true
	for _, rr := range z.rrs {
		if rr.Header().Rrtype == q.Qtype && strings.EqualFold(rr.Header().Name, q.Name) {
			m.Answer = append(m.Answer, rr)
		}
	}
	if len(m.Answer) > 0 && z.key != nil {
		now := time.Now()
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
			Algorithm: z.key.Algorithm, KeyTag: z.key.KeyTag(), SignerName: z.name,
			Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix())}
		if sig.Sign(z.signer, m.Answer) == nil {
			m.Answer = append(m.Answer, sig)
		}
	}
}

// fakeInternet is a hierarchy with the arrangements a walk has to cope with:
//
//	co.jp      a level that is no zone of its own
//	org        a delegation without glue, its server being in net
//	lame       a delegation whose first name server refuses
//	insecure   a delegation without a DS
func fakeInternet(t *testing.T, candidate map[string]*dns.DNSKEY) *Validator {
	t.Helper()
	rr := func(s string) dns.RR {
		r, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	zone := func(name string, signed bool, rrs ...string) *fakeZone {
		z := &fakeZone{name: name}
		if signed {
			z.key, z.signer = genKey(t, name, true)
			z.rrs = append(z.rrs, z.key)
		}
		for _, s := range rrs {
			z.rrs = append(z.rrs, rr(s))
		}
		return z
	}
	ds := func(k *dns.DNSKEY) dns.RR { return k.ToDS(dns.SHA256) }

	jp := zone("jp.", true)
	org := zone("org.", true)
	lame := zone("lame.", true)
	insecure := zone("insecure.", false)
	netZone := zone("net.", false, "ns.other.net. 300 IN A 192.0.2.4")
	refusing := zone("lame.", false)
	refusing.broken = true
	root := zone(".", true,
		"jp. 300 IN NS a.jp.", "a.jp. 300 IN A 192.0.2.1",
		"org. 300 IN NS ns.other.net.",
		"net. 300 IN NS a.net.", "a.net. 300 IN A 192.0.2.3",
		"lame. 300 IN NS a.lame.", "a.lame. 300 IN A 192.0.2.5", "lame. 300 IN NS b.lame.", "b.lame. 300 IN A 192.0.2.6",
		"insecure. 300 IN NS a.insecure.", "a.insecure. 300 IN A 192.0.2.7",
	)
	root.rrs = append(root.rrs, ds(jp.key), ds(org.key), ds(lame.key))
	for name, key := range candidate {
		for _, z := range []*fakeZone{jp, org, lame, insecure} {
			if dns.IsSubDomain(z.name, name) {
				z.rrs = append(z.rrs, ds(key))
			}
		}
	}

	listen := map[string]string{}
	for ip, z := range map[string]*fakeZone{"192.0.2.1": jp, "192.0.2.3": netZone, "192.0.2.4": org,
		"192.0.2.5": refusing, "192.0.2.6": lame, "192.0.2.7": insecure, "198.41.0.4": root} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: z}
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		listen[net.JoinHostPort(ip, "53")] = pc.LocalAddr().String()
	}
	rootDS := root.key.ToDS(dns.SHA256)
	v := NewValidator()
	v.Client.Timeout = time.Second
	v.Anchors = []TrustAnchor{{KeyTag: rootDS.KeyTag, Algorithm: rootDS.Algorithm, DigestType: rootDS.DigestType, DigestHex: rootDS.Digest}}
	v.addr = func(server string) string {
		if to, ok := listen[server]; ok {
			return to
		}
		return "127.0.0.1:1" // nothing there
	}
	return v
}

// TestChainWalk: §7.2, over delegations that aren't one label per zone with
// glue for every name server.
func TestChainWalk(t *testing.T) {
	keys := map[string]*dns.DNSKEY{}
	for _, name := range []string{"example.co.jp.", "example.org.", "example.lame.", "example.insecure."} {
		keys[name], _ = genKey(t, name, true)
	}
	v := fakeInternet(t, keys)
	stranger, _ := genKey(t, "example.org.", true)
	for _, tc := range []struct {
		name, zone string
		key        *dns.DNSKEY
		op         string // "" for success
	}{
		{"level that is not a zone cut", "example.co.jp.", keys["example.co.jp."], ""},
		{"delegation without glue", "example.org.", keys["example.org."], ""},
		{"one of two servers refuses", "example.lame.", keys["example.lame."], ""},
		{"insecure delegation above", "example.insecure.", keys["example.insecure."], "insecure-delegation"},
		{"no DS", "other.org.", stranger, "no-ds-published"},
		{"no DS, below a level that is not a zone cut", "other.co.jp.", stranger, "no-ds-published"},
		{"DS of another key", "example.org.", stranger, "key-mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := v.VerifyChainOfTrust(tc.zone, tc.key)
			var ce *ChainError
			switch {
			case tc.op == "" && err != nil:
				t.Fatalf("expected the chain to verify, got %v", err)
			case tc.op != "" && (!errors.As(err, &ce) || ce.Op != tc.op):
				t.Fatalf("expected a %q error, got %v", tc.op, err)
			}
		})
	}
}

// TestChainWalkIsBounded: the budget ends a walk however many servers a
// delegation names.
func TestChainWalkIsBounded(t *testing.T) {
	key, _ := genKey(t, "example.co.jp.", true)
	v := fakeInternet(t, map[string]*dns.DNSKEY{"example.co.jp.": key})
	v.budget = &walkBudget{queries: 3, deadline: time.Now().Add(time.Minute)}
	if err := v.verifyChain("example.co.jp.", key); err == nil || !strings.Contains(err.Error(), "too many queries") {
		t.Fatalf("expected the query budget to end the walk, got %v", err)
	}
	v.budget = &walkBudget{queries: 100, deadline: time.Now()}
	if err := v.verifyChain("example.co.jp.", key); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("expected the deadline to end the walk, got %v", err)
	}
}

// TestForeignRecordsInAnswerAreIgnored: a validly signed DS RRset of another
// name in the answer must not vouch for the name asked about.
func TestForeignRecordsInAnswerAreIgnored(t *testing.T) {
	key, _ := genKey(t, "other.org.", true)
	rrs := []dns.RR{key.ToDS(dns.SHA256)}
	if got := ownedBy(rrs, "example.co.jp."); len(got) != 0 {
		t.Fatalf("expected records of other.org. to be dropped, got %v", got)
	}
	if got := ownedBy(rrs, "OTHER.org."); len(got) != 1 {
		t.Fatalf("expected names to be compared case-insensitively, got %v", got)
	}
}
