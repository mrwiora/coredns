package sazu

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Authenticated denial of existence with NSEC (RFC 4034 §4, RFC 4035
// §2.3). The server never signs, so it can't synthesize NSEC records at
// answer time: the zone owner's signer computes and signs the complete
// chain as part of every full-zone push (BuildNSECChain), the way an
// offline signer such as dnssec-signzone does, and the server serves the
// right stored record for each negative answer (lookup.go).

// CanonicalCompare orders a and b per RFC 4034 §6.1 ("Canonical DNS Name
// Order"): labels compare as byte strings from the rightmost to the
// leftmost, with US-ASCII letters lowercased, and a name that is a proper
// suffix of another sorts first. Returns a value whose sign indicates order,
// the way strings.Compare's does.
func CanonicalCompare(a, b string) int {
	return slices.Compare(reversedLabels(a), reversedLabels(b))
}

// reversedLabels returns name's labels, rightmost first, lowercased and with
// the escapes of the presentation format (RFC 1035 §5.1) resolved: "\." or
// "\001" stand for one byte, which is what sorts.
func reversedLabels(name string) []string {
	labels := dns.SplitDomainName(dns.Fqdn(name))
	out := make([]string, len(labels))
	for i, l := range labels {
		l = strings.ToLower(l)
		if strings.Contains(l, `\`) {
			l = unescapeLabel(l)
		}
		out[len(labels)-1-i] = l
	}
	return out
}

func unescapeLabel(l string) string {
	out := make([]byte, 0, len(l))
	for i := 0; i < len(l); i++ {
		if l[i] != '\\' || i+1 == len(l) {
			out = append(out, l[i])
			continue
		}
		if i+3 < len(l) {
			if n, err := strconv.ParseUint(l[i+1:i+4], 10, 8); err == nil {
				b := byte(n)
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				out = append(out, b)
				i += 3
				continue
			}
		}
		i++
		out = append(out, l[i])
	}
	return string(out)
}

// SortNamesCanonically sorts names in place in RFC 4034 §6.1 order.
func SortNamesCanonically(names []string) {
	sort.Slice(names, func(i, j int) bool { return CanonicalCompare(names[i], names[j]) < 0 })
}

// CoveringOwner returns which member of sortedOwners (already in
// RFC 4034 canonical order, deduplicated) holds the NSEC record covering
// name: the largest owner canonically less than name, or -- since the
// NSEC chain is circular -- the last owner in the chain if name
// canonically precedes every one of them. ok is false only when
// sortedOwners is empty (no NSEC chain exists for this zone at all).
func CoveringOwner(name string, sortedOwners []string) (owner string, ok bool) {
	if len(sortedOwners) == 0 {
		return "", false
	}
	name = strings.ToLower(dns.Fqdn(name))
	i := sort.Search(len(sortedOwners), func(i int) bool { return CanonicalCompare(sortedOwners[i], name) >= 0 })
	if i == 0 {
		i = len(sortedOwners) // wraps around the end of the chain
	}
	return sortedOwners[i-1], true
}

// denialTTL is the TTL of a zone's NSEC, NSEC3 and NSEC3PARAM records:
// the lesser of the SOA's own TTL and its MINIMUM field (RFC 9077 §3.1).
func denialTTL(soa *dns.SOA) uint32 {
	if soa.Minttl < soa.Hdr.Ttl {
		return soa.Minttl
	}
	return soa.Hdr.Ttl
}

// BuildNSECChain builds the NSEC chain (RFC 4034 §4, RFC 4035 §2.3) for
// a full push's content adds: one NSEC per authoritative name and
// delegation point, in canonical order, circular. Names below a zone cut
// (glue) are left out, and the bitmap at a cut lists only NS, DS (if
// present), NSEC and RRSIG. The records still need signing along with
// the rest of the push.
func BuildNSECChain(soa *dns.SOA, adds []dns.RR) []dns.RR {
	apex := strings.ToLower(dns.Fqdn(soa.Hdr.Name))
	typesByName, _ := denialTypes(apex, adds)

	names := make([]string, 0, len(typesByName))
	for name := range typesByName {
		names = append(names, name)
	}
	SortNamesCanonically(names)

	ttl := denialTTL(soa)
	out := make([]dns.RR, 0, len(names))
	for i, name := range names {
		types := typesByName[name]
		types[dns.TypeNSEC] = true
		types[dns.TypeRRSIG] = true
		out = append(out, &dns.NSEC{
			Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: ttl},
			NextDomain: names[(i+1)%len(names)],
			TypeBitMap: sortedTypes(types),
		})
	}
	return out
}

// sortedTypes returns the set's types in ascending order, as a type bitmap
// is packed.
func sortedTypes(types map[uint16]bool) []uint16 {
	out := make([]uint16, 0, len(types))
	for t := range types {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}
