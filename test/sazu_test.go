package test

import (
	"crypto/ed25519"
	"crypto/tls"
	"path/filepath"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/sazu"

	"github.com/miekg/dns"
)

// sazuPush signs m and sends it, over TLS if network is "tcp-tls".
func sazuPush(t *testing.T, network, addr string, m *dns.Msg, key *dns.DNSKEY, priv ed25519.PrivateKey) {
	t.Helper()
	now := time.Now()
	wire, err := sazu.SignUpdate(m, key, priv, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c := &dns.Client{Net: network, Timeout: 5 * time.Second, TLSConfig: &tls.Config{InsecureSkipVerify: true}}
	co, err := c.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer co.Close()
	co.SetDeadline(now.Add(5 * time.Second))
	if _, err := co.Write(wire); err != nil {
		t.Fatal(err)
	}
	resp, err := co.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("push: %s", dns.RcodeToString[resp.Rcode])
	}
}

// sazuZone returns a push of the whole zone with the given serial, whose www
// has the address addr. It is a control change that makes the zone's version
// equal to the serial.
func sazuZone(t *testing.T, zone, addr string, serial uint32, key *dns.DNSKEY, priv ed25519.PrivateKey) *dns.Msg {
	t.Helper()
	var rrs []dns.RR
	for _, s := range []string{
		zone + " 300 IN NS ns1." + zone,
		"ns1." + zone + " 300 IN A 192.0.2.53",
		"www." + zone + " 300 IN A " + addr,
	} {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		rrs = append(rrs, rr)
	}
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns: "ns1." + zone, Mbox: "hostmaster." + zone, Serial: serial, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300}
	m, err := sazu.BuildFullZonePush(zone, soa, rrs, key, priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.Answer = append(m.Answer, sazu.BuildVersionPrereq(zone, uint64(serial-1)))
	return m
}

func sazuAsk(t *testing.T, addr, name string, qtype uint16) string {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	r, err := dns.Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answer) != 1 {
		t.Fatalf("%s %s: %s, %d answers", name, dns.TypeToString[qtype], dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	switch rr := r.Answer[0].(type) {
	case *dns.A:
		return rr.A.String()
	case *dns.TXT:
		return rr.Txt[0]
	}
	return ""
}

// TestSazuServerBlocks: two blocks on one address each receive their pushes,
// a cache in the block doesn't hide them, and they survive a reload.
func TestSazuServerBlocks(t *testing.T) {
	db := filepath.ToSlash(filepath.Join(t.TempDir(), "sazu.db"))
	block := func(zone string) string {
		return zone + `:0 {
			bind 127.0.0.1
			cache 300
			sazu {
				insecure_skip_chain_validation
				db ` + db + `
			}
		}
		`
	}
	corefile := block("example.org") + block("example.net")
	server, udp, tcp, err := CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { server.Stop() }()

	type signer struct {
		key  *dns.DNSKEY
		priv ed25519.PrivateKey
	}
	signers := make(map[string]signer)
	for _, zone := range []string{"example.org.", "example.net."} {
		key, priv, err := sazu.GenerateEd25519Key(zone, true)
		if err != nil {
			t.Fatal(err)
		}
		signers[zone] = signer{key, priv}
		version := "_sazu-version." + zone
		if v := sazuAsk(t, udp, version, dns.TypeTXT); v != "0" {
			t.Fatalf("%s: version %s before onboarding", zone, v)
		}
		for i, addr := range []string{"192.0.2.1", "192.0.2.2"} {
			serial := uint32(i + 1)
			sazuPush(t, "tcp", tcp, sazuZone(t, zone, addr, serial, key, priv), key, priv)
			if got := sazuAsk(t, udp, "www."+zone, dns.TypeA); got != addr {
				t.Errorf("%s: www is %s after pushing %s", zone, got, addr)
			}
			if v := sazuAsk(t, udp, version, dns.TypeTXT); v != string(rune('0'+serial)) {
				t.Errorf("%s: version %s after push %d", zone, v, serial)
			}
		}
	}

	if server, err = server.Restart(NewInput(corefile)); err != nil {
		t.Fatal(err)
	}
	udp, tcp = CoreDNSServerPorts(server, 0)
	for zone, s := range signers {
		sazuPush(t, "tcp", tcp, sazuZone(t, zone, "192.0.2.3", 3, s.key, s.priv), s.key, s.priv)
		if got := sazuAsk(t, udp, "www."+zone, dns.TypeA); got != "192.0.2.3" {
			t.Errorf("%s: www is %s after the reload", zone, got)
		}
	}
}

func TestSazuOverTLS(t *testing.T) {
	server, _, addr, err := CoreDNSServerAndPorts(`tls://example.org:0 {
		bind 127.0.0.1
		tls ../plugin/tls/test_cert.pem ../plugin/tls/test_key.pem
		sazu {
			insecure_skip_chain_validation
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	key, priv, err := sazu.GenerateEd25519Key("example.org.", true)
	if err != nil {
		t.Fatal(err)
	}
	sazuPush(t, "tcp-tls", addr, sazuZone(t, "example.org.", "192.0.2.1", 1, key, priv), key, priv)
}
