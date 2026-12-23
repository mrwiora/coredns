package main

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin/sazu"

	"github.com/miekg/dns"
)

// parentZone is a zone signed on the fly.
type parentZone struct {
	name string
	key  *dns.DNSKEY
	priv ed25519.PrivateKey

	mu      sync.Mutex
	static  []dns.RR
	dynamic map[string][]dns.RR // by delegated zone, set by the registrar
}

func newParentZone(name string) (*parentZone, error) {
	key, priv, err := sazu.GenerateEd25519Key(name, true)
	if err != nil {
		return nil, err
	}
	z := &parentZone{name: name, key: key, priv: priv, dynamic: map[string][]dns.RR{}}
	z.static = []dns.RR{key}
	z.add(name + " 60 IN SOA ns.test. hostmaster.test. 1 3600 900 604800 60")
	return z, nil
}

func (z *parentZone) add(s string) {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	z.static = append(z.static, rr)
}

func (z *parentZone) records() []dns.RR {
	z.mu.Lock()
	defer z.mu.Unlock()
	out := slices.Clone(z.static)
	for _, rrs := range z.dynamic {
		out = append(out, rrs...)
	}
	return out
}

func pick(rrs []dns.RR, name string, rtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == rtype && strings.EqualFold(rr.Header().Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

func (z *parentZone) signed(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	now := time.Now()
	sig := &dns.RRSIG{
		Hdr:       dns.RR_Header{Name: rrs[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrs[0].Header().Ttl},
		Algorithm: z.key.Algorithm, KeyTag: z.key.KeyTag(), SignerName: z.name,
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(24 * time.Hour).Unix()),
	}
	if err := sig.Sign(z.priv, rrs); err != nil {
		panic(err)
	}
	return append(slices.Clone(rrs), sig)
}

// absent proves that name has none of the types it doesn't have.
func (z *parentZone) absent(rrs []dns.RR, name string) []dns.RR {
	types := []uint16{dns.TypeRRSIG, dns.TypeNSEC}
	for _, rr := range rrs {
		if strings.EqualFold(rr.Header().Name, name) && !slices.Contains(types, rr.Header().Rrtype) {
			types = append(types, rr.Header().Rrtype)
		}
	}
	slices.Sort(types)
	next := `\000.` + name
	if name == "." {
		next = `\000.`
	}
	return z.signed([]dns.RR{&dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 60}, NextDomain: next, TypeBitMap: types}})
}

// addresses returns what rrs has for the name servers in section.
func addresses(rrs, section []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range section {
		if ns, ok := rr.(*dns.NS); ok {
			out = append(out, pick(rrs, ns.Ns, dns.TypeA)...)
		}
	}
	return out
}

func (z *parentZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.SetEdns0(1232, true)
	defer func() { _ = w.WriteMsg(m) }()
	q := r.Question[0]
	name := strings.ToLower(q.Name)
	if !dns.IsSubDomain(z.name, name) {
		m.Rcode = dns.RcodeRefused
		return
	}
	rrs := z.records()
	for _, rr := range rrs {
		cut := strings.ToLower(rr.Header().Name)
		if rr.Header().Rrtype != dns.TypeNS || cut == z.name || !dns.IsSubDomain(cut, name) || cut == name && q.Qtype == dns.TypeDS {
			continue
		}
		m.Ns = pick(rrs, cut, dns.TypeNS)
		if ds := z.signed(pick(rrs, cut, dns.TypeDS)); ds != nil {
			m.Ns = append(m.Ns, ds...)
		} else {
			m.Ns = append(m.Ns, z.absent(rrs, cut)...)
		}
		m.Extra = append(m.Extra, addresses(rrs, m.Ns)...)
		return
	}
	m.Authoritative = true
	m.Answer = z.signed(pick(rrs, name, q.Qtype))
	m.Extra = append(m.Extra, addresses(rrs, m.Answer)...)
	if m.Answer == nil {
		m.Ns = append(z.signed(pick(rrs, z.name, dns.TypeSOA)), z.absent(rrs, name)...)
	}
}

// runParent serves ".", "test." and "noglue.", each on an address of its
// own. noglue.'s name server is in test., so its delegation has no glue.
func runParent(args []string) error {
	fs := flag.NewFlagSet("parent", flag.ExitOnError)
	rootIP := fs.String("root", "198.41.0.4", "address of the root server")
	testIP := fs.String("test", "203.0.113.53", "address of the server of test.")
	noglueIP := fs.String("noglue", "203.0.113.54", "address of the server of noglue.")
	anchors := fs.String("anchors", "root.ds", "file to write the root's DS record to")
	control := fs.String("control", ":8080", "address of the registrar interface")
	_ = fs.Parse(args)

	zones := map[string]*parentZone{}
	for _, name := range []string{".", "test.", "noglue."} {
		z, err := newParentZone(name)
		if err != nil {
			return err
		}
		zones[name] = z
	}
	root, test, noglue := zones["."], zones["test."], zones["noglue."]
	root.add(". 60 IN NS root.test.")
	root.add("root.test. 60 IN A " + *rootIP)
	root.add("test. 60 IN NS ns.test.")
	root.add("ns.test. 60 IN A " + *testIP)
	root.add("noglue. 60 IN NS ns-noglue.test.")
	root.static = append(root.static, test.key.ToDS(dns.SHA256), noglue.key.ToDS(dns.SHA256))
	test.add("test. 60 IN NS ns.test.")
	test.add("ns.test. 60 IN A " + *testIP)
	test.add("root.test. 60 IN A " + *rootIP)
	test.add("ns-noglue.test. 60 IN A " + *noglueIP)
	noglue.add("noglue. 60 IN NS ns-noglue.test.")

	if err := os.WriteFile(*anchors, []byte(root.key.ToDS(dns.SHA256).String()+"\n"), 0o644); err != nil {
		return err
	}
	errs := make(chan error)
	for ip, z := range map[string]*parentZone{*rootIP: root, *testIP: test, *noglueIP: noglue} {
		for _, network := range []string{"udp", "tcp"} {
			srv := &dns.Server{Addr: net.JoinHostPort(ip, "53"), Net: network, Handler: z}
			go func() { errs <- srv.ListenAndServe() }()
		}
	}
	// PUT /<zone>: the body, in zone-file format, is what the zone's parent
	// publishes about it from now on.
	http.HandleFunc("PUT /{zone}", func(w http.ResponseWriter, r *http.Request) {
		zone := strings.ToLower(dns.Fqdn(r.PathValue("zone")))
		labels := dns.SplitDomainName(zone)
		tld := zones[dns.Fqdn(labels[len(labels)-1])]
		if tld == nil || len(labels) < 2 {
			http.Error(w, "no such parent", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var rrs []dns.RR
		p := dns.NewZoneParser(bytes.NewReader(body), ".", "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			if !dns.IsSubDomain(zone, rr.Header().Name) {
				http.Error(w, "not yours: "+rr.String(), http.StatusForbidden)
				return
			}
			rrs = append(rrs, rr)
		}
		if err := p.Err(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tld.mu.Lock()
		tld.dynamic[zone] = rrs
		tld.mu.Unlock()
		fmt.Printf("%s now has %d records\n", zone, len(rrs))
	})
	go func() { errs <- http.ListenAndServe(*control, nil) }()
	return <-errs
}

// runRegistrar sets a zone's delegation and DS records at the lab's parent.
func runRegistrar(args []string) error {
	fs := flag.NewFlagSet("registrar", flag.ExitOnError)
	parent := fs.String("parent", "", "host:port of the parent's registrar interface")
	zone := fs.String("zone", "", "zone")
	ns := fs.String("ns", "", "address of its name server; empty for no delegation")
	digest := fs.Uint("digest", uint(dns.SHA256), "DS digest type")
	var ksks []string
	fs.Func("ksk", "key file to publish a DS for (repeatable)", func(s string) error { ksks = append(ksks, s); return nil })
	_ = fs.Parse(args)

	z := dns.Fqdn(*zone)
	var body strings.Builder
	if *ns != "" {
		fmt.Fprintf(&body, "%s 60 IN NS ns1.%s\nns1.%s 60 IN A %s\n", z, z, z, *ns)
	}
	for _, path := range ksks {
		priv, err := sazu.LoadPrivateKey(path, nil)
		if err != nil {
			return err
		}
		ds := sazu.DNSKEYFor(z, priv, true).ToDS(uint8(*digest))
		ds.Hdr.Ttl = 60
		fmt.Fprintln(&body, ds)
	}
	req, err := http.NewRequest(http.MethodPut, "http://"+*parent+"/"+z, strings.NewReader(body.String()))
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("%s: %s", resp.Status, msg)
	}
	return nil
}
