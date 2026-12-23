package sazu

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// checkZoneContent checks a content push's records against the rules every
// zone has to follow, which a signature can't vouch for:
//
//   - one SOA, at the apex, and an NS RRset there (RFC 1034 §4.2.1); no DS at
//     the apex (RFC 4035 §2.4);
//   - all records of an RRset share one TTL (RFC 2181 §5.2);
//   - a name with a CNAME has no other data but its RRSIGs and NSEC
//     (RFC 2181 §10.1, RFC 4035 §2.5), and only one CNAME;
//   - a name has at most one DNAME, and no names below it (RFC 6672 §2.4).
//
// ops is the push's update section; only class-zclass adds are checked.
func checkZoneContent(ops []dns.RR, zone string, zclass uint16) error {
	apex := normalizeZone(zone)
	ttls := map[rrsetKey]uint32{}
	types := map[string]map[uint16]int{}
	dnames := map[string]bool{}
	for _, rr := range ops {
		h := rr.Header()
		if h.Class != zclass || h.Rrtype == dns.TypeRRSIG {
			continue
		}
		name := strings.ToLower(dns.Fqdn(h.Name))
		if h.Rrtype == dns.TypeSOA && name != apex {
			return fmt.Errorf("%s: SOA below the zone apex (RFC 1035 §5.2)", name)
		}
		k := rrsetKey{name: name, rtype: h.Rrtype}
		if ttl, seen := ttls[k]; seen && ttl != h.Ttl {
			return fmt.Errorf("%s/%s: records of one RRset have different TTLs (RFC 2181 §5.2)", name, dns.TypeToString[h.Rrtype])
		}
		ttls[k] = h.Ttl
		if types[name] == nil {
			types[name] = map[uint16]int{}
		}
		types[name][h.Rrtype]++
		if h.Rrtype == dns.TypeDNAME {
			dnames[name] = true
		}
	}

	switch at := types[apex]; {
	case at[dns.TypeSOA] != 1:
		return fmt.Errorf("%s: %d SOA records, a zone has exactly one (RFC 1035 §5.2)", apex, at[dns.TypeSOA])
	case at[dns.TypeNS] == 0:
		return fmt.Errorf("%s: no NS records at the zone apex (RFC 1034 §4.2.1)", apex)
	case at[dns.TypeDS] > 0:
		return fmt.Errorf("%s: DS records at the zone apex belong to the parent (RFC 4035 §2.4)", apex)
	}
	for name, byType := range types {
		if n := byType[dns.TypeCNAME]; n > 0 {
			if n > 1 {
				return fmt.Errorf("%s: more than one CNAME (RFC 2181 §10.1)", name)
			}
			for t := range byType {
				if t != dns.TypeCNAME && t != dns.TypeNSEC {
					return fmt.Errorf("%s: CNAME and %s at the same name (RFC 2181 §10.1)", name, dns.TypeToString[t])
				}
			}
		}
		if byType[dns.TypeDNAME] > 1 {
			return fmt.Errorf("%s: more than one DNAME (RFC 6672 §2.4)", name)
		}
		if d := dnameAbove(name, apex, dnames); d != "" && byType[dns.TypeNSEC3] == 0 {
			return fmt.Errorf("%s: name below the DNAME at %s (RFC 6672 §2.4)", name, d)
		}
	}
	return nil
}

// dnameAbove returns the closest proper ancestor of name in dnames, or "".
func dnameAbove(name, apex string, dnames map[string]bool) string {
	if len(dnames) == 0 {
		return ""
	}
	for n := name; n != apex && n != "."; {
		i, _ := dns.NextLabel(n, 0)
		if n = n[i:]; n == "" {
			return ""
		}
		if dnames[n] {
			return n
		}
	}
	return ""
}

// maxNSEC3Iterations is the most extra NSEC3 iterations a push may use. The
// server hashes for every negative answer, and resolvers treat zones with
// more than a few as unsigned (RFC 9276 §3.2).
const maxNSEC3Iterations = 50

// checkDenialChain checks that a content push carries one complete NSEC or
// NSEC3 chain that describes exactly the zone it comes with (RFC 4034 §4,
// RFC 4035 §2.3, RFC 5155 §7.1), with the RFC 9077 TTL. The server can't
// create or repair a chain, so any gap would stay until the next push and
// make answers fail validation. ops must have passed checkZoneContent.
func checkDenialChain(ops []dns.RR, zone string, zclass uint16) error {
	apex := normalizeZone(zone)
	var adds []dns.RR
	var soa *dns.SOA
	var params []*dns.NSEC3PARAM
	nsecs := map[string]*dns.NSEC{}
	nsec3s := map[string]*dns.NSEC3{} // by owner hash
	for _, rr := range ops {
		h := rr.Header()
		if h.Class != zclass {
			continue
		}
		name := strings.ToLower(dns.Fqdn(h.Name))
		switch r := rr.(type) {
		case *dns.SOA:
			soa = r
		case *dns.NSEC:
			if nsecs[name] != nil {
				return fmt.Errorf("%s: more than one NSEC", name)
			}
			nsecs[name] = r
		case *dns.NSEC3:
			i, _ := dns.NextLabel(name, 0)
			if name[i:] != apex {
				return fmt.Errorf("%s: NSEC3 not directly below the apex", name)
			}
			hash := name[:i-1]
			if nsec3s[hash] != nil {
				return fmt.Errorf("%s: more than one NSEC3", name)
			}
			nsec3s[hash] = r
		case *dns.NSEC3PARAM:
			if name != apex {
				return fmt.Errorf("%s: NSEC3PARAM below the apex", name)
			}
			params = append(params, r)
		}
		adds = append(adds, rr)
	}
	if soa == nil {
		return fmt.Errorf("no SOA") // can't happen after checkZoneContent
	}

	switch {
	case len(nsecs) > 0 && len(nsec3s)+len(params) > 0:
		return fmt.Errorf("both NSEC and NSEC3 records; a zone uses one of them")
	case len(nsecs) > 0:
		return checkNSECChain(soa, adds, nsecs)
	case len(nsec3s) == 0:
		return fmt.Errorf("no NSEC or NSEC3 chain")
	case len(params) != 1:
		return fmt.Errorf("%d NSEC3PARAM records with an NSEC3 chain, expected one", len(params))
	}
	return checkNSEC3Chain(apex, soa, adds, nsec3s, params[0])
}

func checkNSECChain(soa *dns.SOA, adds []dns.RR, got map[string]*dns.NSEC) error {
	want := BuildNSECChain(soa, adds)
	for _, rr := range want {
		w := rr.(*dns.NSEC)
		name := w.Hdr.Name
		g := got[name]
		if g == nil {
			return fmt.Errorf("%s: missing from the NSEC chain", name)
		}
		if !strings.EqualFold(g.NextDomain, w.NextDomain) {
			return fmt.Errorf("%s: NSEC points to %s, the next name is %s", name, g.NextDomain, w.NextDomain)
		}
		if err := checkDenialRecord(name, "NSEC", g.TypeBitMap, w.TypeBitMap, g.Hdr.Ttl, w.Hdr.Ttl); err != nil {
			return err
		}
		delete(got, name)
	}
	for name := range got {
		return fmt.Errorf("%s: NSEC at a name that has none in a complete chain", name)
	}
	return nil
}

func checkNSEC3Chain(apex string, soa *dns.SOA, adds []dns.RR, got map[string]*dns.NSEC3, param *dns.NSEC3PARAM) error {
	if param.Hash != dns.SHA1 || param.Flags != 0 {
		return fmt.Errorf("NSEC3PARAM with hash algorithm %d and flags %d, expected 1 and 0", param.Hash, param.Flags)
	}
	if param.Iterations > maxNSEC3Iterations {
		return fmt.Errorf("%d NSEC3 iterations, the limit is %d (RFC 9276 recommends 0)", param.Iterations, maxNSEC3Iterations)
	}
	ttl := denialTTL(soa)
	if param.Hdr.Ttl != ttl {
		return fmt.Errorf("NSEC3PARAM has TTL %d, expected %d (RFC 9077)", param.Hdr.Ttl, ttl)
	}

	hashes := make([]string, 0, len(got))
	for hash := range got {
		hashes = append(hashes, hash)
	}
	sort.Strings(hashes)
	for i, hash := range hashes {
		r := got[hash]
		if r.Hash != param.Hash || r.Iterations != param.Iterations || !strings.EqualFold(r.Salt, param.Salt) {
			return fmt.Errorf("NSEC3 %s: parameters differ from the NSEC3PARAM", hash)
		}
		if next := hashes[(i+1)%len(hashes)]; !strings.EqualFold(r.NextDomain, next) {
			return fmt.Errorf("NSEC3 %s: points to %s, the next one is %s", hash, r.NextDomain, next)
		}
	}

	// Only what opt-out leaves out may lack an NSEC3, and only in a span
	// that has the Opt-Out flag (RFC 5155 §6).
	required := nsec3Names(apex, adds, true)
	described := make(map[string]bool, len(got))
	for name, types := range nsec3Names(apex, adds, false) {
		hash := NSEC3Hash(name, param)
		described[hash] = true
		r := got[hash]
		if r == nil {
			if _, must := required[name]; !must {
				if h, _ := CoveringHash(hash, hashes); got[h].Flags&1 != 0 {
					continue
				}
			}
			return fmt.Errorf("%s: missing from the NSEC3 chain", name)
		}
		if err := checkDenialRecord(name, "NSEC3", r.TypeBitMap, sortedTypes(types), r.Hdr.Ttl, ttl); err != nil {
			return err
		}
	}
	for _, hash := range hashes {
		if !described[hash] {
			return fmt.Errorf("NSEC3 %s: no name of the zone has this hash", hash)
		}
	}
	return nil
}

func checkDenialRecord(name, kind string, gotTypes, wantTypes []uint16, gotTTL, wantTTL uint32) error {
	got := slices.Clone(gotTypes)
	slices.Sort(got)
	if !slices.Equal(got, wantTypes) {
		return fmt.Errorf("%s: %s lists types %s, the name has %s", name, kind, typeNames(got), typeNames(wantTypes))
	}
	if gotTTL != wantTTL {
		return fmt.Errorf("%s: %s has TTL %d, expected %d (RFC 9077)", name, kind, gotTTL, wantTTL)
	}
	return nil
}

func typeNames(types []uint16) string {
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = dns.Type(t).String()
	}
	return "[" + strings.Join(names, " ") + "]"
}
