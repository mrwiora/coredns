package sazu

import (
	"fmt"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// contactOwnerPrefix names the reserved owner SAZU treats as its §11.4
// registration-contact record: a TXT RRset at "_sazu-contact.<zone>"
// rather than a new field bolted onto the wire format. Piggybacking on an
// ordinary Add/Delete RRset op lets a contact address ride the exact same
// authenticated UPDATE as everything else -- SIG(0) already authenticates
// the whole message, so no separate signature, transaction, or transport
// is needed just for this. It is deliberately stripped out of the ops
// before they ever reach zone content (prerequisites, RRSIG verification,
// ApplyUpdateOps, the served zone): unlike a DNSKEY, a customer's
// registered contact address has no reason to be public, queryable DNS
// data, and unlike zone content it is never itself DNSSEC-signed.
const contactOwnerPrefix = "_sazu-contact."

func contactOwnerName(zone string) string {
	return contactOwnerPrefix + normalizeZone(zone)
}

// ContactOwnerName returns the reserved owner name a client (sazuctl,
// sazu-watchd) addresses a §11.4 registration-contact op to for zone.
// Exported so a client can construct the op itself with dns.Msg.Insert/
// Remove -- see BuildContactOp for the common case.
func ContactOwnerName(zone string) string { return contactOwnerName(zone) }

// BuildContactOp builds the TXT record a client sends, as an ordinary
// Insert-shaped RFC 2136 Add op, to register addrs as zone's §11.4
// contact. It is deliberately NOT run through SignZoneContent: a contact
// registration is not zone content and is never itself DNSSEC-signed
// (SIG(0) on the containing UPDATE already authenticates it) -- a client
// that instead hand-built and signed this RRset would just have its
// RRSIG silently dropped by the server (see splitContactOps), so this
// exists to make the signature-free path the easy, obvious one.
func BuildContactOp(zone string, addrs []string) (*dns.TXT, error) {
	if _, err := validateContactAddresses(addrs); err != nil {
		return nil, err
	}
	return &dns.TXT{
		Hdr: dns.RR_Header{Name: contactOwnerName(zone), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 3600},
		Txt: addrs,
	}, nil
}

// ContactUpdate is the effect a push's contact-record op should have on a
// zone's registered contact: Addresses non-empty sets it, nil/empty
// clears it.
type ContactUpdate struct {
	Addresses []string
}

// splitContactOps separates zone's contact directive, if present, from the
// rest of ops: either TXT records to add, whose strings together are the new
// addresses, or a delete that clears the contact. RRSIGs over the TXT RRset,
// which a client may have made along with those of its zone, are dropped.
// Anything else at the reserved name is an error.
func splitContactOps(ops []dns.RR, zone string) (rest []dns.RR, update *ContactUpdate, err error) {
	owner := contactOwnerName(zone)
	rest = make([]dns.RR, 0, len(ops))
	var addrs []string
	added, cleared := false, false
	for _, rr := range ops {
		h := rr.Header()
		if !strings.EqualFold(h.Name, owner) {
			rest = append(rest, rr)
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok && h.Class == dns.ClassINET && sig.TypeCovered == dns.TypeTXT {
			continue
		}
		txt, isTXT := rr.(*dns.TXT)
		switch {
		case isTXT && h.Class == dns.ClassINET && h.Rdlength > 0:
			added = true
			addrs = append(addrs, txt.Txt...)
		case h.Rrtype == dns.TypeTXT && (h.Class == dns.ClassNONE || h.Class == dns.ClassANY && h.Rdlength == 0):
			cleared = true
		default:
			return nil, nil, fmt.Errorf("malformed contact directive")
		}
	}
	switch {
	case added && cleared:
		return nil, nil, fmt.Errorf("a contact directive either sets or clears the contact")
	case added:
		valid, err := validateContactAddresses(addrs)
		if err != nil {
			return nil, nil, err
		}
		return rest, &ContactUpdate{Addresses: valid}, nil
	case cleared:
		return rest, &ContactUpdate{}, nil
	}
	return rest, nil, nil
}

// validateContactAddresses checks each address carries a scheme
// sazu-watchd (§11.4) knows how to alert through: "mailto:" (RFC 6068) for
// email, or "http"/"https" for a webhook POST. Keeping this a closed set,
// rather than accepting an opaque string, is what lets sazu-watchd
// dispatch on scheme alone with no further per-zone configuration.
func validateContactAddresses(addrs []string) ([]string, error) {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !hasNonEmptySchemePrefix(a, "mailto:") && !hasNonEmptySchemePrefix(a, "https://") {
			return nil, fmt.Errorf("contact address %q: must start with mailto: or https://", a)
		}
		// TXT strings hold any byte. A line break would turn one address
		// into two in the database, the second unchecked.
		if strings.ContainsFunc(a, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' }) {
			return nil, fmt.Errorf("contact address %q: control characters and backslashes are not allowed", a)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("contact record carries no non-empty addresses")
	}
	return out, nil
}

func hasNonEmptySchemePrefix(s, scheme string) bool {
	return strings.HasPrefix(s, scheme) && len(s) > len(scheme)
}

// ContactRegistry tracks each zone's registered contact addresses (§11.4)
// in memory -- read by sazu-watchd, via the same DB that backs this, to
// know where to send delegation-change alerts (§11.4).
type ContactRegistry struct {
	mu       sync.RWMutex
	contacts map[string][]string
}

// NewContactRegistry returns an empty ContactRegistry.
func NewContactRegistry() *ContactRegistry {
	return &ContactRegistry{contacts: make(map[string][]string)}
}

// Get returns the registered contact addresses for zone, if any.
func (r *ContactRegistry) Get(zone string) ([]string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.contacts[normalizeZone(zone)]
	return a, ok
}

// Set replaces zone's registered contact addresses. Passing a nil/empty
// addrs clears it.
func (r *ContactRegistry) Set(zone string, addrs []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(addrs) == 0 {
		delete(r.contacts, normalizeZone(zone))
		return
	}
	r.contacts[normalizeZone(zone)] = addrs
}
