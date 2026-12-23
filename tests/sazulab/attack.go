package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/coredns/plugin/sazu"

	"github.com/miekg/dns"
)

func exchange(network, target string, wire []byte) (string, error) {
	var conn net.Conn
	var err error
	if network == "tcp-tls" {
		conn, err = tls.Dial("tcp", target, nil) // trusts SSL_CERT_FILE
	} else {
		conn, err = net.DialTimeout(network, target, 5*time.Second)
	}
	if err != nil {
		return "", err
	}
	defer conn.Close()
	c := &dns.Conn{Conn: conn}
	_ = conn.SetDeadline(time.Now().Add(40 * time.Second))
	if _, err := c.Write(wire); err != nil {
		return "", err
	}
	resp, err := c.ReadMsg()
	if err != nil {
		return "", err
	}
	status, detail, _ := sazu.ResponseStatus(resp)
	return strings.TrimSpace(dns.RcodeToString[resp.Rcode] + " " + status + " " + detail), nil
}

func network(udp bool) string {
	if udp {
		return "udp"
	}
	return "tcp"
}

func sign(m *dns.Msg, key *dns.DNSKEY, priv ed25519.PrivateKey) ([]byte, error) {
	now := time.Now()
	return sazu.SignUpdate(m, key, priv, now.Add(-time.Minute), now.Add(time.Hour))
}

// runAttack sends KSK rollovers by keys made up on the spot, and prints one
// line per answer.
func runAttack(args []string) error {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to attack")
	target := fs.String("target", "", "host:port")
	udp := fs.Bool("udp", false, "send over UDP")
	n := fs.Int("n", 1, "how many")
	_ = fs.Parse(args)

	query := func(name string, qtype uint16) ([]dns.RR, error) {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(q, *target)
		if err != nil {
			return nil, err
		}
		return resp.Answer, nil
	}
	rrs, err := query(*zone, dns.TypeDNSKEY)
	if err != nil {
		return err
	}
	var current []*dns.DNSKEY
	var ksk *dns.DNSKEY
	for _, rr := range rrs {
		if k, ok := rr.(*dns.DNSKEY); ok {
			current = append(current, k)
			if k.Flags&dns.SEP != 0 {
				ksk = k
			}
		}
	}
	version, err := query(sazu.VersionOwnerName(dns.Fqdn(*zone)), dns.TypeTXT)
	if err != nil || len(version) == 0 || ksk == nil {
		return fmt.Errorf("%s isn't onboarded at %s (%v)", *zone, *target, err)
	}
	v, err := strconv.ParseUint(version[0].(*dns.TXT).Txt[0], 10, 64)
	if err != nil {
		return err
	}
	for range *n {
		key, priv, err := sazu.GenerateEd25519Key(dns.Fqdn(*zone), true)
		if err != nil {
			return err
		}
		m, err := sazu.BuildKSKRolloverPush(*zone, current, ksk, key, priv)
		if err != nil {
			return err
		}
		m.Answer = append(m.Answer, sazu.BuildVersionPrereq(*zone, v))
		wire, err := sign(m, key, priv)
		if err != nil {
			return err
		}
		answer, err := exchange(network(*udp), *target, wire)
		if err != nil {
			return err
		}
		fmt.Println(answer)
	}
	return nil
}

// runSend sends a message given in hex on stdin as it is: for replays.
func runSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	target := fs.String("target", "", "host:port")
	udp := fs.Bool("udp", false, "send over UDP")
	overTLS := fs.Bool("tls", false, "send over TLS")
	_ = fs.Parse(args)
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	wire, err := hex.DecodeString(strings.TrimSpace(string(in)))
	if err != nil {
		return err
	}
	via := network(*udp)
	if *overTLS {
		via = "tcp-tls"
	}
	answer, err := exchange(via, *target, wire)
	if err != nil {
		return err
	}
	fmt.Println(answer)
	return nil
}

// runBadZone pushes content that is properly signed but wrong.
func runBadZone(args []string) error {
	fs := flag.NewFlagSet("badzone", flag.ExitOnError)
	zone := fs.String("zone", "", "zone")
	keyPath := fs.String("zsk-key", "", "its ZSK")
	target := fs.String("target", "", "host:port")
	kind := fs.String("kind", "", "nochain, nons, expired or partial")
	_ = fs.Parse(args)
	priv, err := sazu.LoadPrivateKey(*keyPath, nil)
	if err != nil {
		return err
	}
	z := dns.Fqdn(*zone)
	zsk := sazu.DNSKEYFor(z, priv, false)
	hdr := func(rtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: z, Rrtype: rtype, Class: dns.ClassINET, Ttl: 60}
	}
	soa := &dns.SOA{Hdr: hdr(dns.TypeSOA), Ns: "ns1." + z, Mbox: "hostmaster." + z, Serial: 4000000000, Refresh: 3600, Retry: 900, Expire: 604800, Minttl: 60}
	ns := &dns.NS{Hdr: hdr(dns.TypeNS), Ns: "ns1." + z}
	rrs := []dns.RR{soa, ns}
	from, until := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	switch *kind {
	case "nochain":
	case "nons":
		rrs = []dns.RR{soa}
		rrs = append(rrs, sazu.BuildNSECChain(soa, rrs)...)
	case "expired":
		rrs = append(rrs, sazu.BuildNSECChain(soa, rrs)...)
		until = time.Now().Add(-time.Minute)
	case "partial":
		rrs = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "partial." + z, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 66)}}
	default:
		return fmt.Errorf("unknown -kind %q", *kind)
	}
	signed, err := sazu.SignZoneContentSplit(rrs, nil, nil, zsk, priv, from, until)
	if err != nil {
		return err
	}
	m := new(dns.Msg)
	m.SetUpdate(z)
	m.Insert(signed)
	m.SetEdns0(4096, false)
	wire, err := sign(m, zsk, priv)
	if err != nil {
		return err
	}
	answer, err := exchange("tcp", *target, wire)
	if err != nil {
		return err
	}
	fmt.Println(answer)
	return nil
}
