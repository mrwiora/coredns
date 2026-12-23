package sazu

import (
	"crypto"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// SignZoneContent signs every authoritative RRset in rrs (grouped by
// owner name and type) with one key: SignZoneContentSplit with the same
// key as KSK and ZSK. Returns rrs plus one RRSIG per signed RRset, in the
// order the RRsets first appear. dnskeyRR must be signer's public key.
func SignZoneContent(rrs []dns.RR, dnskeyRR *dns.DNSKEY, signer crypto.Signer, inception, expiration time.Time) ([]dns.RR, error) {
	return SignZoneContentSplit(rrs, dnskeyRR, signer, dnskeyRR, signer, inception, expiration)
}

// SignZoneContentSplit signs the DNSKEY RRset with ksk and every other
// authoritative RRset with zsk (RFC 4034's KSK/ZSK convention). The NS
// RRset at a delegation and glue below it are left unsigned (RFC 4035
// §2.2). kskSigner is unused when rrs holds no DNSKEY RRset.
func SignZoneContentSplit(rrs []dns.RR, ksk *dns.DNSKEY, kskSigner crypto.Signer, zsk *dns.DNSKEY, zskSigner crypto.Signer, inception, expiration time.Time) ([]dns.RR, error) {
	groups := groupRRsets(rrs)
	apex := zoneApex(rrs)
	cuts := zoneCuts(apex, rrs)
	out := make([]dns.RR, 0, len(rrs)+len(groups))
	for _, group := range groups {
		out = append(out, group...)
		h := group[0].Header()
		if !isAuthoritativeRRset(h.Name, h.Rrtype, apex, cuts) {
			continue // delegation NS and glue stay unsigned (RFC 4035 §2.2)
		}
		dnskeyRR, signer := zsk, zskSigner
		if group[0].Header().Rrtype == dns.TypeDNSKEY {
			dnskeyRR, signer = ksk, kskSigner
		}
		sig, err := signOneRRset(group, dnskeyRR, signer, inception, expiration)
		if err != nil {
			return nil, err
		}
		out = append(out, sig)
	}
	return out, nil
}

// rrsetKey identifies one RRset: owner name (lowercased -- names are
// already stored lowercase throughout this package, but grouping is
// cheap insurance against a caller that didn't) plus type.
type rrsetKey struct {
	name  string
	rtype uint16
}

// groupRRsets partitions rrs into RRsets by (owner name, type), preserving
// the order each group first appears in -- signing (and later, serving)
// wants records processed one RRset at a time, not one record at a time.
func groupRRsets(rrs []dns.RR) [][]dns.RR {
	var order []rrsetKey
	groups := make(map[rrsetKey][]dns.RR)
	for _, rr := range rrs {
		h := rr.Header()
		k := rrsetKey{name: strings.ToLower(h.Name), rtype: h.Rrtype}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], rr)
	}
	result := make([][]dns.RR, len(order))
	for i, k := range order {
		result[i] = groups[k]
	}
	return result
}

// signOneRRset signs one RRset. The RRSIG's own TTL is set to the
// RRset's (RFC 4034 §3): miekg/dns's Sign sets only the Original TTL
// field, and a zero-TTL RRSIG is dropped from resolver caches mid-
// validation, which makes validation fail.
func signOneRRset(rrset []dns.RR, dnskeyRR *dns.DNSKEY, signer crypto.Signer, inception, expiration time.Time) (*dns.RRSIG, error) {
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Ttl: rrset[0].Header().Ttl},
		Algorithm:  dnskeyRR.Algorithm,
		KeyTag:     dnskeyRR.KeyTag(),
		SignerName: dnskeyRR.Hdr.Name,
		Inception:  uint32(inception.Unix()),  //nolint:gosec // G115: RFC 4034 §3.1.5 timestamps are serial numbers modulo 2^32
		Expiration: uint32(expiration.Unix()), //nolint:gosec // G115: RFC 4034 §3.1.5 timestamps are serial numbers modulo 2^32
	}
	if err := sig.Sign(signer, rrset); err != nil {
		h := rrset[0].Header()
		return nil, fmt.Errorf("signing %s/%s: %w", h.Name, dns.TypeToString[h.Rrtype], err)
	}
	return sig, nil
}

// VerifySignedRRsets checks that every non-RRSIG Add-shaped RRset among
// ops has at least one covering RRSIG, also present in ops, that
// verifies against any key in candidates and is within its validity
// window at now. It is VerifySignedRRsetsSplit with no separate
// DNSKEY-RRset signer: every RRset, the DNSKEY RRset included, may be
// covered by any candidate. serveUpdate itself never uses this form --
// see VerifySignedRRsetsSplit for the rule it enforces instead.
func VerifySignedRRsets(candidates []*dns.DNSKEY, ops []dns.RR, zclass uint16, now time.Time) (string, error) {
	return VerifySignedRRsetsSplit(candidates, nil, ops, zclass, now)
}

// errExpiredSignature: an RRSIG verifies but is outside its validity window.
var errExpiredSignature = errors.New("RRSIG is outside its validity window")

// VerifySignedRRsetsSplit is the check serveUpdate runs on every update
// (SIG(0) only proves who sent an update, never that what it carries will
// validate once served):
//
//   - every RRset ops adds that is the zone's authoritative data must be
//     covered by an RRSIG in ops. The NS RRset at a delegation point and
//     glue below it must not be (RFC 4035 §2.2); the zone cuts are those of
//     the pushed content;
//   - every RRSIG in ops must cover an RRset ops adds, verify against a key
//     permitted to sign it, and be within its validity window at now. An
//     extra bad one is no better than a missing one: it would be served
//     beside, or instead of, the good one;
//   - an apex DNSKEY RRset may only be signed by a key in dnskeySigners (the
//     zone's KSK), every other RRset by any key in candidates. A validating
//     resolver accepts a DNSKEY RRset only from a key the parent's DS
//     matches (RFC 4035 §5.2). nil dnskeySigners means "same as candidates".
//
// Deletes are ignored. The caller must make sure the added records are each
// RRset as it will be served, since that is what the signatures are verified
// over.
//
// On failure it also returns a SAZU status code where one is more specific
// than ERR_SIG_INVALID, or "".
func VerifySignedRRsetsSplit(candidates, dnskeySigners []*dns.DNSKEY, ops []dns.RR, zclass uint16, now time.Time) (string, error) {
	if dnskeySigners == nil {
		dnskeySigners = candidates
	}

	var adds []dns.RR
	var sigs []*dns.RRSIG
	for _, rr := range ops {
		if rr.Header().Class != zclass {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			sigs = append(sigs, sig)
			continue
		}
		adds = append(adds, rr)
	}
	groups := groupRRsets(adds)
	byKey := make(map[rrsetKey][]dns.RR, len(groups))
	for _, group := range groups {
		h := group[0].Header()
		byKey[rrsetKey{name: strings.ToLower(h.Name), rtype: h.Rrtype}] = group
	}
	apex := zoneApex(adds)
	cuts := zoneCuts(apex, adds)

	covered := make(map[rrsetKey]bool, len(groups))
	for _, sig := range sigs {
		name, rtype := strings.ToLower(sig.Hdr.Name), dns.TypeToString[sig.TypeCovered]
		k := rrsetKey{name: name, rtype: sig.TypeCovered}
		group := byKey[k]
		if group == nil {
			return "", fmt.Errorf("sazu: RRSIG at %s covers %s, but this update adds no such RRset", name, rtype)
		}
		if !isAuthoritativeRRset(name, sig.TypeCovered, apex, cuts) {
			return "", fmt.Errorf("sazu: RRSIG at %s covers %s, which is delegation or glue data and must not be signed (RFC 4035 §2.2)", name, rtype)
		}
		signers := candidates
		if sig.TypeCovered == dns.TypeDNSKEY {
			signers = dnskeySigners
		}
		if !signatureVerifies(sig, group, signers) {
			return "", fmt.Errorf("sazu: RRSIG at %s over %s (key tag %d) does not verify against a key allowed to sign that RRset", name, rtype, sig.KeyTag)
		}
		if !sig.ValidityPeriod(now) {
			return statusErrExpiredSignature, fmt.Errorf("sazu: %s/%s: %w", name, rtype, errExpiredSignature)
		}
		covered[k] = true
	}
	for _, group := range groups {
		h := group[0].Header()
		if isAuthoritativeRRset(h.Name, h.Rrtype, apex, cuts) && !covered[rrsetKey{name: strings.ToLower(h.Name), rtype: h.Rrtype}] {
			return "", fmt.Errorf("sazu: no valid RRSIG covers %s/%s", h.Name, dns.TypeToString[h.Rrtype])
		}
	}
	return "", nil
}

// signatureVerifies reports whether sig is a signature over rrset by one of
// signers. Its label count must be that of the owner name itself: a lower one
// marks a wildcard expansion (RFC 4035 §5.3.2), which nothing in a zone is.
func signatureVerifies(sig *dns.RRSIG, rrset []dns.RR, signers []*dns.DNSKEY) bool {
	labels := dns.CountLabel(sig.Hdr.Name)
	if strings.HasPrefix(sig.Hdr.Name, "*.") {
		labels--
	}
	if int(sig.Labels) != labels {
		return false
	}
	for _, k := range signers {
		if sig.KeyTag == k.KeyTag() && sig.Algorithm == k.Algorithm && sig.Verify(k, rrset) == nil {
			return true
		}
	}
	return false
}
