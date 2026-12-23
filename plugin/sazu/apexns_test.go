package sazu

import (
	"crypto"

	"github.com/miekg/dns"
)

// Every zone needs an apex NS RRset, which most tests have no other reason
// to mention: these wrappers add one to the records they push.

func apexNS(zone string) *dns.NS {
	return &dns.NS{Hdr: dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns1.example.net."}
}

func withApexNS(zone string, rrs []dns.RR) []dns.RR {
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeNS && rr.Header().Name == dns.Fqdn(zone) {
			return rrs
		}
	}
	return append([]dns.RR{apexNS(zone)}, rrs...)
}

func buildFullZonePushNS(zone string, soa *dns.SOA, rrs []dns.RR, key *dns.DNSKEY, signer crypto.Signer, previousSOA *dns.SOA) (*dns.Msg, error) {
	return BuildFullZonePush(zone, soa, withApexNS(zone, rrs), key, signer, previousSOA)
}

func buildFullZonePushNSEC3NS(zone string, soa *dns.SOA, rrs []dns.RR, key *dns.DNSKEY, signer crypto.Signer, previousSOA *dns.SOA, opts NSEC3Options) (*dns.Msg, error) {
	return BuildFullZonePushNSEC3(zone, soa, withApexNS(zone, rrs), key, signer, previousSOA, opts)
}

func buildContentPushNS(zone string, soa *dns.SOA, rrs []dns.RR, zsk *dns.DNSKEY, signer crypto.Signer, previousSOA *dns.SOA) (*dns.Msg, error) {
	return BuildContentPush(zone, soa, withApexNS(zone, rrs), zsk, signer, previousSOA)
}
