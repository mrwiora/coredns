package sazu

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// decommissionOwnerPrefix names the reserved owner SAZU treats as a
// request to remove a zone entirely: a TXT RRset at
// "_sazu-decommission.<zone>", the same piggyback-on-an-ordinary-RRset-op
// convention contact.go already uses for the §11.4 registration-contact
// record. This is the one operation that removes a zone's KSK along with
// everything else -- there is otherwise no way to fully un-onboard a
// zone at all: every ordinary RFC 2136 delete-shaped op deliberately
// protects the apex SOA (see ZoneData.deleteRRsetLocked/deleteNameLocked),
// and nothing else in this package ever touches the KSK except a
// rollover, which replaces it rather than removing it.
const decommissionOwnerPrefix = "_sazu-decommission."

// decommissionMarkerValue is the fixed TXT content a decommission op
// carries. Its exact text is never inspected for meaning beyond "this op
// is present" -- unlike the contact record, there is no data to carry
// here, just a directive -- but a recognizable, non-empty value (rather
// than, say, an empty TXT) makes a decommission op unambiguous in a
// packet capture or audit log excerpt.
const decommissionMarkerValue = "decommission"

func decommissionOwnerName(zone string) string {
	return decommissionOwnerPrefix + normalizeZone(zone)
}

// BuildDecommissionOp builds the TXT record a client sends, as an
// ordinary Insert-shaped RFC 2136 Add op, to request zone's removal. Like
// BuildContactOp, this is deliberately NOT run through SignZoneContent: a
// decommission directive is not zone content and is never itself
// DNSSEC-signed -- SIG(0) on the containing UPDATE, required to be the
// KSK's (see splitDecommissionOps), already authenticates it.
func BuildDecommissionOp(zone string) *dns.TXT {
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: decommissionOwnerName(zone), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 3600},
		Txt: []string{decommissionMarkerValue},
	}
}

// splitDecommissionOps separates zone's decommission directive, if present,
// from the rest of ops. That nothing else comes with it is checked by
// checkKinds. Anything but the one TXT record (or an RRSIG over it, which
// is dropped) at the reserved name is an error.
func splitDecommissionOps(ops []dns.RR, zone string) (rest []dns.RR, decommission bool, err error) {
	owner := decommissionOwnerName(zone)
	rest = make([]dns.RR, 0, len(ops))
	for _, rr := range ops {
		h := rr.Header()
		if !strings.EqualFold(h.Name, owner) {
			rest = append(rest, rr)
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok && h.Class == dns.ClassINET && sig.TypeCovered == dns.TypeTXT {
			continue
		}
		if _, ok := rr.(*dns.TXT); !ok || h.Class != dns.ClassINET || h.Rdlength == 0 {
			return nil, false, fmt.Errorf("malformed decommission directive")
		}
		if decommission {
			return nil, false, fmt.Errorf("more than one decommission directive in update")
		}
		decommission = true
	}
	return rest, decommission, nil
}
