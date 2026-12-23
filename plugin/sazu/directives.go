package sazu

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// directives is an update section taken apart: the control data at the
// reserved owner names (§5.2), and everything else.
type directives struct {
	contact        *ContactUpdate
	decommission   bool
	cancelRollover bool
	segment        *segmentInfo
	rest           []dns.RR
}

// splitDirectives strips the control data from ops. Anything at a reserved
// name other than the directive that belongs there is an error, so none of
// it can end up as zone content.
func splitDirectives(ops []dns.RR, zone string) (*directives, error) {
	d := &directives{}
	rest, contact, err := splitContactOps(ops, zone)
	if err != nil {
		return nil, err
	}
	d.contact = contact
	if rest, d.decommission, err = splitDecommissionOps(rest, zone); err != nil {
		return nil, err
	}
	if rest, d.cancelRollover, err = splitCancelRolloverOps(rest, zone); err != nil {
		return nil, err
	}
	if touchesReservedName(rest, zone) {
		return nil, fmt.Errorf("the version is only ever written by the server")
	}
	segmentOwner := segmentOwnerPrefix + normalizeZone(zone)
	for _, rr := range rest {
		if !strings.EqualFold(rr.Header().Name, segmentOwner) {
			d.rest = append(d.rest, rr)
			continue
		}
		txt, ok := rr.(*dns.TXT)
		if !ok || rr.Header().Class != dns.ClassINET || d.segment != nil {
			return nil, fmt.Errorf("malformed segment directive")
		}
		if d.segment, err = parseSegmentInfo(txt.Txt); err != nil {
			return nil, err
		}
	}
	return d, nil
}
