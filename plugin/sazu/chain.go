package sazu

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// RootHints are the 13 IANA root server addresses, "ip:53" ready to pass to
// a dns.Client.
var RootHints = []string{
	"198.41.0.4:53",
	"199.9.14.201:53",
	"192.33.4.12:53",
	"199.7.91.13:53",
	"192.203.230.10:53",
	"192.5.5.241:53",
	"192.112.36.4:53",
	"198.97.190.53:53",
	"192.36.148.17:53",
	"192.58.128.30:53",
	"193.0.14.129:53",
	"199.7.83.42:53",
	"202.12.27.33:53",
}

// ChainError is returned by Validator methods. The Op field names which
// step of the chain walk failed, for callers that want to distinguish
// e.g. "no DS published yet" from "signature didn't verify" without
// string-matching Error().
type ChainError struct {
	Op  string
	Msg string
}

func (e *ChainError) Error() string { return fmt.Sprintf("sazu: chain-of-trust: %s: %s", e.Op, e.Msg) }

func chainErr(op, format string, args ...any) error {
	return &ChainError{Op: op, Msg: fmt.Sprintf(format, args...)}
}

// errNoDSRecords is returned internally by fetchAndVerifyDS when the
// parent answered authoritatively but currently publishes no DS at all
// for the queried name (an authoritative NOERROR/NODATA, not a failure).
// VerifyChainOfTrust checks for this specifically only on its *final*
// fetchAndVerifyDS call (the target zone's own parent), re-tagging it as
// ChainError{Op: "no-ds-published"} -- the single most common, expected
// state for a zone that has never been onboarded before, worth
// distinguishing from every other way the chain can fail (a broken
// ancestor, a network error, a key that doesn't match a DS that *does*
// exist) so a client can tell someone exactly what to do next instead of
// a bare "rejected."
var errNoDSRecords = errors.New("no DS records found")

// ChainValidator is the interface Sazu depends on for the §7.2
// chain-of-trust cross-check -- satisfied by *Validator, and small enough
// that tests can supply a fake implementation to exercise handler.go's
// response-shaping logic (in particular the ERR_NO_DS_PUBLISHED path)
// without making real network queries.
type ChainValidator interface {
	VerifyChainOfTrust(zone string, candidateKey *dns.DNSKEY) error
}

// Validator performs DNSSEC chain-of-trust validation from the hardcoded
// root trust anchor down to a zone's immediate parent -- the cryptographic
// check SAZU's design doc §7.2 calls the "chain-of-trust cross-check,"
// and that a first-contact SAZU push depends on for its security: without
// it, a DS lookup is just a plaintext UDP answer anyone off-path could
// forge, and "anchored to the root" would be a claim with nothing behind
// it.
//
// Scope, deliberately (see PREREQUISITES.md and the design doc's own
// scoping notes): this validates exactly what SAZU needs and nothing more.
//
//   - No NSEC/NSEC3 negative-answer proofs. SAZU only ever asks "does a DS
//     matching this key exist," never "prove no DS exists."
//   - No opportunistic multi-algorithm-set handling beyond trying every
//     RRSIG present until one verifies. Any break in the chain is a hard
//     failure, not a downgrade.
//   - The target zone's own DNSKEY RRset is never fetched or trusted here.
//     At first contact that zone may not be live/signed by anyone yet --
//     only the parent's DS RRset for it is validated.
//   - Uses its own small DO-bit-aware queries (via dns.Client) rather than
//     any of CoreDNS's existing resolving paths, so this has zero
//     interaction with, or risk to, ordinary query handling.
type Validator struct {
	Client *dns.Client

	// Anchors are the root trust anchors validation bootstraps from. Nil
	// means RootTrustAnchors(), the built-in list.
	Anchors []TrustAnchor

	// AnchorFile, if set, is where the anchors come from instead.
	AnchorFile *AnchorFile

	// budget bounds the queries of one walk; nil is no bound.
	budget *walkBudget

	// addr maps a server address to the one to contact; tests set it.
	addr func(string) string
}

// walkBudget bounds what one chain-of-trust walk may cost. The names below
// the TLDs, and the name servers they point to, are chosen by whoever sent
// the update.
type walkBudget struct {
	queries  int
	deadline time.Time
}

const (
	walkMaxQueries = 80
	walkTimeout    = 30 * time.Second
	// maxHostDepth bounds how deep resolving name servers' addresses may
	// lead to resolving other name servers' addresses.
	maxHostDepth = 3
)

func (v *Validator) anchors() []TrustAnchor {
	if v.AnchorFile != nil {
		return v.AnchorFile.Anchors()
	}
	if v.Anchors != nil {
		return v.Anchors
	}
	return RootTrustAnchors()
}

// NewValidator returns a Validator with a default 5s query timeout.
func NewValidator() *Validator {
	return &Validator{Client: &dns.Client{Timeout: 5 * time.Second}}
}

// VerifyChainOfTrust checks that candidateKey is anchored to the root for
// zone: the parent of zone publishes a DS record matching it, and every
// step of the delegation chain from the root down to that parent is
// cryptographically signed and matches the previous step's trust.
// Fail-closed: any missing record, invalid/expired signature, or network
// error is a validation failure, never a silent pass.
func (v *Validator) VerifyChainOfTrust(zone string, candidateKey *dns.DNSKEY) error {
	zone = dns.Fqdn(zone)
	if zone == "." {
		return chainErr("verify", "cannot validate the root zone itself")
	}
	walk := *v
	walk.budget = &walkBudget{queries: walkMaxQueries, deadline: time.Now().Add(walkTimeout)}
	return walk.verifyChain(zone, candidateKey)
}

// verifyChain walks from the root towards zone one label at a time. A label
// needn't be a zone of its own ("co.jp" isn't, nor are most levels below
// "ip6.arpa"): where the zone reached so far has no delegation, its servers
// are asked about the next name too. Whether there is a delegation is learned
// from unsigned answers, which is safe: what counts is that every DS RRset is
// signed by the zone reached so far, and nothing below an undiscovered
// delegation is.
func (v *Validator) verifyChain(zone string, candidateKey *dns.DNSKEY) error {
	// The root's DNSKEY RRset is trusted through the configured anchors, as
	// the root has no parent.
	servers := RootHints
	keys, err := v.fetchAndVerifyDNSKEYAtRoot(servers)
	if err != nil {
		return err
	}

	labels := dns.SplitDomainName(zone)
	for i := len(labels) - 1; i >= 0; i-- {
		name := dns.Fqdn(strings.Join(labels[i:], "."))
		ds, err := v.fetchAndVerifyDS(name, servers, keys)
		noDS := errors.Is(err, errNoDSRecords)
		if err != nil && !noDS {
			return err
		}
		if name == zone {
			if noDS {
				return &ChainError{Op: "no-ds-published", Msg: "no DS record published yet for " + zone}
			}
			return matchCandidateDS(zone, ds, candidateKey)
		}

		ns, addrs, err := v.fetchDelegation(name, servers)
		if err != nil {
			return err
		}
		if noDS {
			if len(ns) > 0 {
				return chainErr("insecure-delegation", "%s is delegated without a DS record, so nothing below it can be validated", name)
			}
			log.Debugf("chain-of-trust for %s: %s is not a zone of its own", zone, name)
			continue
		}
		if len(ns) == 0 {
			return chainErr("delegation", "no NS records found to reach %s's own servers", name)
		}
		if len(addrs) == 0 {
			addrs = v.resolveHosts(ns, 0)
		}
		if len(addrs) == 0 {
			return chainErr("delegation", "no address found for any of %s's own servers", name)
		}
		if keys, err = v.fetchAndVerifyDNSKEY(name, addrs, ds); err != nil {
			return err
		}
		servers = addrs
		log.Debugf("chain-of-trust for %s: %s verified (%d key(s))", zone, name, len(keys))
	}
	return chainErr("verify", "zone %q has no labels", zone)
}

// matchCandidateDS is VerifyChainOfTrust's final step: candidateKey must
// match one of zone's (already validated) DS records with an acceptable
// digest type.
func matchCandidateDS(zone string, finalDS []*dns.DS, candidateKey *dns.DNSKEY) error {
	weakMatch := false
	for _, ds := range finalDS {
		if !dsMatchesKey(ds, candidateKey) {
			continue
		}
		// Only a SHA-256 or SHA-384 DS counts (RFC 8624: SHA-1 digests
		// are NOT RECOMMENDED for DS, and SHA-1's collision resistance is
		// exactly what a DS digest relies on).
		if ds.DigestType == dns.SHA256 || ds.DigestType == dns.SHA384 {
			return nil
		}
		weakMatch = true
	}
	if weakMatch {
		return &ChainError{Op: "weak-ds-digest", Msg: fmt.Sprintf(
			"the only DS for %s matching this key uses a SHA-1 digest; publish a SHA-256 (digest type 2) DS for it", zone)}
	}
	// A DS *is* published for zone -- just not one matching this key.
	// Tagged separately from a generic "verify" failure because it needs
	// its own diagnostic (handler.go's ERR_UNKNOWN_SIGNER): the DS found
	// here isn't necessarily an attacker's. It's just as likely to be
	// pre-existing DNSSEC this zone's current host already publishes
	// (its own key, unrelated to SAZU) -- something a client needs to
	// know about before doing anything that might disturb it.
	return &ChainError{Op: "key-mismatch", Msg: fmt.Sprintf("a DS record is published for %s, but none of them match the candidate key", zone)}
}

// dsMatchesKey reports whether ds is the DS record for key, recomputing
// key's digest with ds's own digest algorithm rather than assuming SHA-256.
func dsMatchesKey(ds *dns.DS, key *dns.DNSKEY) bool {
	candidate := key.ToDS(ds.DigestType)
	if candidate == nil {
		return false
	}
	return candidate.KeyTag == ds.KeyTag &&
		candidate.Algorithm == ds.Algorithm &&
		strings.EqualFold(candidate.Digest, ds.Digest)
}

// fetchAndVerifyDNSKEYAtRoot fetches the root's DNSKEY RRset, verifies it
// against the hardcoded trust anchor and its own RRSIG, and returns the
// trusted set.
func (v *Validator) fetchAndVerifyDNSKEYAtRoot(servers []string) ([]*dns.DNSKEY, error) {
	resp, err := v.queryDO(".", dns.TypeDNSKEY, servers)
	if err != nil {
		return nil, err
	}
	if !resp.Authoritative || resp.Rcode != dns.RcodeSuccess {
		return nil, chainErr("root-dnskey", "root did not answer authoritatively for its own DNSKEY")
	}
	keys, sigs := splitKeysAndSigs(ownedBy(resp.Answer, "."))
	if len(keys) == 0 {
		return nil, chainErr("root-dnskey", "no DNSKEY records returned for the root")
	}

	var anchored []*dns.DNSKEY
	for _, k := range keys {
		for _, a := range v.anchors() {
			if a.Matches(k) {
				anchored = append(anchored, k)
				break
			}
		}
	}
	if len(anchored) == 0 {
		return nil, chainErr("root-dnskey", "no root DNSKEY matches the pinned trust anchor")
	}

	// The RRset must be signed by an anchored key itself -- not merely
	// contain one. Otherwise anyone able to answer this query could add
	// a key of their own next to the real one, sign with it, and have
	// every key in the set trusted from here on down.
	if err := verifyAnyRRSIG(".", toRR(keys), dns.TypeDNSKEY, sigs, anchored); err != nil {
		return nil, chainErr("root-dnskey", "%v", err)
	}
	return keys, nil
}

// fetchAndVerifyDNSKEY fetches zone's own DNSKEY RRset and verifies it
// against a DS RRset already trusted from its parent: the whole RRset
// must carry a verifying RRSIG from a key that matches that DS (RFC 4035
// §5.2) -- not from just any key in the set, which whoever answered the
// query could have added themselves.
func (v *Validator) fetchAndVerifyDNSKEY(zone string, servers []string, trustedDS []*dns.DS) ([]*dns.DNSKEY, error) {
	resp, err := v.queryDO(zone, dns.TypeDNSKEY, servers)
	if err != nil {
		return nil, err
	}
	if !resp.Authoritative || resp.Rcode != dns.RcodeSuccess {
		return nil, chainErr("dnskey", "%s did not answer authoritatively for its own DNSKEY", zone)
	}
	keys, sigs := splitKeysAndSigs(ownedBy(resp.Answer, zone))
	if len(keys) == 0 {
		return nil, chainErr("dnskey", "no DNSKEY records found for %s", zone)
	}

	var matched []*dns.DNSKEY
	for _, k := range keys {
		for _, ds := range trustedDS {
			if dsMatchesKey(ds, k) {
				matched = append(matched, k)
				break
			}
		}
	}
	if len(matched) == 0 {
		return nil, chainErr("dnskey", "no DNSKEY in %s's key set matches the trusted DS", zone)
	}

	if err := verifyAnyRRSIG(zone, toRR(keys), dns.TypeDNSKEY, sigs, matched); err != nil {
		return nil, chainErr("dnskey", "%s: %v", zone, err)
	}
	return keys, nil
}

// fetchAndVerifyDS fetches the DS RRset child published *at* servers (the
// parent zone's own authoritative servers -- DS records live in the
// parent, signed by the parent's key set), using the already-trusted
// trustedKeys.
func (v *Validator) fetchAndVerifyDS(child string, servers []string, trustedKeys []*dns.DNSKEY) ([]*dns.DS, error) {
	resp, err := v.queryDO(child, dns.TypeDS, servers)
	if err != nil {
		return nil, err
	}
	dsRecords, sigs := splitDSAndSigs(ownedBy(resp.Answer, child))
	if len(dsRecords) == 0 {
		return nil, fmt.Errorf("%s: %w", child, errNoDSRecords)
	}

	if err := verifyAnyRRSIG(child, toRR(dsRecords), dns.TypeDS, sigs, trustedKeys); err != nil {
		return nil, chainErr("ds", "%s: %v", child, err)
	}
	return dsRecords, nil
}

// fetchDelegation asks servers for zone's NS RRset and returns the name
// servers and, as far as the answer has them, their addresses. No name
// servers means that zone is not delegated. Nothing here is signed; see
// verifyChain for why that is fine.
func (v *Validator) fetchDelegation(zone string, servers []string) (ns, addrs []string, err error) {
	resp, err := v.exchange(zone, dns.TypeNS, servers, func(m *dns.Msg) bool {
		return m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError
	})
	if err != nil {
		return nil, nil, chainErr("delegation", "%v", err)
	}
	ns, addrs = delegationIn(resp, zone)
	return ns, addrs, nil
}

// delegationIn returns the name servers resp gives for zone, and the
// addresses it gives for them, IPv4 first.
func delegationIn(resp *dns.Msg, zone string) (ns, addrs []string) {
	names := map[string]bool{}
	for _, rr := range concatRR(resp.Answer, resp.Ns) {
		if r, ok := rr.(*dns.NS); ok && strings.EqualFold(r.Hdr.Name, zone) && !names[strings.ToLower(r.Ns)] {
			names[strings.ToLower(r.Ns)] = true
			ns = append(ns, strings.ToLower(r.Ns))
		}
	}
	var v6 []string
	for _, rr := range concatRR(resp.Answer, resp.Extra) {
		if !names[strings.ToLower(rr.Header().Name)] {
			continue
		}
		switch r := rr.(type) {
		case *dns.A:
			addrs = append(addrs, net.JoinHostPort(r.A.String(), "53"))
		case *dns.AAAA:
			v6 = append(v6, net.JoinHostPort(r.AAAA.String(), "53"))
		}
	}
	return ns, append(addrs, v6...)
}

// resolveHosts looks up addresses of name servers their parent gave no glue
// for, because their names are in another zone. The first name that has any
// is enough.
func (v *Validator) resolveHosts(hosts []string, depth int) []string {
	if depth >= maxHostDepth {
		return nil
	}
	for _, host := range hosts {
		if addrs := v.resolveHost(host, depth); len(addrs) > 0 {
			return addrs
		}
	}
	return nil
}

// resolveHost resolves host's addresses iteratively from the root.
func (v *Validator) resolveHost(host string, depth int) []string {
	var addrs []string
	servers, zone := RootHints, "."
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		for {
			resp, err := v.exchange(host, qtype, servers, func(m *dns.Msg) bool {
				return m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError
			})
			if err != nil {
				break
			}
			for _, rr := range resp.Answer {
				if !strings.EqualFold(rr.Header().Name, host) {
					continue
				}
				switch r := rr.(type) {
				case *dns.A:
					addrs = append(addrs, net.JoinHostPort(r.A.String(), "53"))
				case *dns.AAAA:
					addrs = append(addrs, net.JoinHostPort(r.AAAA.String(), "53"))
				}
			}
			// A referral must lead closer to host.
			next := ""
			for _, rr := range resp.Ns {
				if owner := strings.ToLower(rr.Header().Name); rr.Header().Rrtype == dns.TypeNS &&
					dns.IsSubDomain(owner, host) && owner != zone && dns.IsSubDomain(zone, owner) {
					next = owner
				}
			}
			if resp.Authoritative || next == "" {
				break
			}
			ns, glue := delegationIn(resp, next)
			if len(glue) == 0 {
				glue = v.resolveHosts(ns, depth+1)
			}
			if len(glue) == 0 {
				break
			}
			servers, zone = glue, next
		}
	}
	return addrs
}

// queryDO queries servers for name/qtype with the DO bit, returning the
// first authoritative answer. One that isn't, or is an error, only says that
// this server is broken.
func (v *Validator) queryDO(name string, qtype uint16, servers []string) (*dns.Msg, error) {
	resp, err := v.exchange(name, qtype, servers, func(m *dns.Msg) bool {
		return m.Authoritative && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
	})
	if err != nil {
		return nil, chainErr("query", "%v", err)
	}
	return resp, nil
}

// exchange sends one query to each of servers in turn until one gives an
// answer that accept accepts, over TCP where UDP truncates it.
func (v *Validator) exchange(name string, qtype uint16, servers []string, accept func(*dns.Msg) bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, true)
	m.RecursionDesired = false

	lastErr := fmt.Errorf("no servers given")
	for _, server := range servers {
		client := *v.Client
		if b := v.budget; b != nil {
			if b.queries--; b.queries < 0 {
				lastErr = fmt.Errorf("too many queries needed")
				break
			}
			left := time.Until(b.deadline)
			if left <= 0 {
				lastErr = fmt.Errorf("took too long")
				break
			}
			if client.Timeout > left {
				client.Timeout = left
			}
		}
		addr := server
		if v.addr != nil {
			addr = v.addr(server)
		}
		resp, _, err := client.Exchange(m, addr)
		if err == nil && resp.Truncated {
			client.Net = "tcp"
			resp, _, err = client.Exchange(m, addr)
		}
		if err != nil {
			log.Debugf("chain-of-trust: %s for %s/%s: %v", server, name, dns.TypeToString[qtype], err)
			lastErr = err
			continue
		}
		if !accept(resp) {
			lastErr = fmt.Errorf("%s answered %s, authoritative=%t", server, dns.RcodeToString[resp.Rcode], resp.Authoritative)
			continue
		}
		return resp, nil
	}
	return nil, fmt.Errorf("no usable answer for %s/%s: %w", name, dns.TypeToString[qtype], lastErr)
}

// verifyAnyRRSIG tries every RRSIG in sigs against every key in keyset
// whose tag/algorithm match, until one verifies (RFC 4034 canonicalization
// and the actual crypto check are both handled by RRSIG.Verify itself).
// Returns nil on the first success, an error if every combination was
// tried and none verified or matched the validity window.
func verifyAnyRRSIG(owner string, rrset []dns.RR, covered uint16, sigs []*dns.RRSIG, keyset []*dns.DNSKEY) error {
	if len(rrset) == 0 {
		return fmt.Errorf("empty rrset for %s", owner)
	}
	now := time.Now()
	for _, sig := range sigs {
		if sig.TypeCovered != covered || !sig.ValidityPeriod(now) {
			continue
		}
		for _, key := range keyset {
			if key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm {
				continue
			}
			if err := sig.Verify(key, rrset); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("no RRSIG for %s verifies against the trusted key set", owner)
}

// ownedBy returns the records of rrs at name. The answer to a query can hold
// others, and a valid signature on those says nothing about name.
func ownedBy(rrs []dns.RR, name string) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if strings.EqualFold(rr.Header().Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

func splitKeysAndSigs(rrs []dns.RR) ([]*dns.DNSKEY, []*dns.RRSIG) {
	var keys []*dns.DNSKEY
	var sigs []*dns.RRSIG
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			keys = append(keys, v)
		case *dns.RRSIG:
			if v.TypeCovered == dns.TypeDNSKEY {
				sigs = append(sigs, v)
			}
		}
	}
	return keys, sigs
}

func splitDSAndSigs(rrs []dns.RR) ([]*dns.DS, []*dns.RRSIG) {
	var ds []*dns.DS
	var sigs []*dns.RRSIG
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *dns.DS:
			ds = append(ds, v)
		case *dns.RRSIG:
			if v.TypeCovered == dns.TypeDS {
				sigs = append(sigs, v)
			}
		}
	}
	return ds, sigs
}

// toRR upcasts a slice of a concrete RR type to []dns.RR, which is what
// RRSIG.Verify and IsRRset expect.
func toRR[T dns.RR](items []T) []dns.RR {
	out := make([]dns.RR, len(items))
	for i, it := range items {
		out[i] = it
	}
	return out
}

func concatRR(a, b []dns.RR) []dns.RR {
	out := make([]dns.RR, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}
