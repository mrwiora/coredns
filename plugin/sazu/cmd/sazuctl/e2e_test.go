package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/sazu"

	"github.com/miekg/dns"
)

// startTestServer boots a real dnsserver.Server, with a fresh sazu.Sazu
// plugin instance installed, listening on UDP and TCP on the same
// ephemeral port -- exactly what a real coredns binary does. Tests in
// this file exercise the actual sazuctl subcommand entry points
// (run* functions, the same code `main` dispatches to for a real
// command-line invocation) against it, end to end over real sockets --
// this is the CLI's own black-box behavior, not just the plugin
// package's internal API (see plugin/sazu/zsk_test.go for that level).
// Chain-of-trust validation is skipped (no real parent zone to publish a
// DS against in a test), matching every other test in this package that
// needs a KSK rollover to succeed.
func startTestServer(t *testing.T) string {
	t.Helper()
	s := &sazu.Sazu{
		Zones:                       []string{"."},
		Store:                       sazu.NewStore(),
		Keys:                        sazu.NewKeyRegistry(),
		Contacts:                    sazu.NewContactRegistry(),
		Validator:                   sazu.NewValidator(),
		Capture:                     sazu.NewRawCapture(5*time.Second, 64),
		InsecureSkipChainValidation: true,
		// Version checks enforced, as setup.go always does: these tests
		// then also prove every sazuctl command that needs a version
		// prerequisite actually sends the right one.
		Versions: sazu.NewVersionRegistry(),
		Segments: sazu.NewSegmentStore(sazu.DefaultMaxZoneSize),
		// Hold-down on, as setup.go defaults it: rotate-key -role ksk
		// must then get through by co-signing with the old KSK.
		Pending:          sazu.NewPendingRollovers(),
		RolloverHoldDown: sazu.DefaultRolloverHoldDown,
	}
	cfg := &dnsserver.Config{
		Zone:        ".",
		Transport:   "dns",
		ListenHosts: []string{"127.0.0.1"},
		Port:        "0",
	}
	cfg.AddPlugin(func(next plugin.Handler) plugin.Handler {
		s.Next = next
		return s
	})
	cfg.AllowOpcode(dns.OpcodeUpdate)
	cfg.UDPDecorateReaderFunc = s.Capture.DecorateReaderFunc
	cfg.TCPDecorateReaderFunc = s.Capture.DecorateReaderFunc

	srv, err := dnsserver.NewServer("127.0.0.1:0", []*dnsserver.Config{cfg})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Binding TCP first (to learn an available ephemeral port) and then
	// UDP to that exact same port. TCP goes first because Windows
	// reserves blocks of TCP ports (excluded port ranges) that its UDP
	// ephemeral allocator happily hands out, so the other order can fail
	// on every retry. The gap between the two calls is still an inherent,
	// if narrow, TOCTOU race: under load, something else on the machine
	// can grab that UDP port. Retrying with a fresh TCP port each time
	// makes that vanishingly unlikely to affect a real test run, at
	// negligible cost on the far more common immediate-success path.
	var pc net.PacketConn
	var l net.Listener
	for attempt := 0; ; attempt++ {
		l, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		_, port, serr := net.SplitHostPort(l.Addr().String())
		if serr != nil {
			t.Fatalf("SplitHostPort: %v", serr)
		}
		pc, err = net.ListenPacket("udp", "127.0.0.1:"+port)
		if err == nil {
			break
		}
		l.Close()
		if attempt >= 19 {
			t.Fatalf("ListenPacket (after %d attempts): %v", attempt+1, err)
		}
	}
	t.Cleanup(func() { pc.Close() })
	go func() { _ = srv.ServePacket(pc) }()
	t.Cleanup(func() { l.Close() })
	go func() { _ = srv.Serve(l) }()

	t.Cleanup(func() { _ = srv.Stop() })
	return pc.LocalAddr().String()
}

// queryA queries addr for name's A records over UDP via a real
// dns.Client -- a genuine round trip, the same as any real resolver or
// operator's `dig` would make, to confirm a push's content actually
// became servable rather than just checking the push's own response.
func queryA(t *testing.T, addr, name string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	c := new(dns.Client)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("querying %s: %v", name, err)
	}
	return resp.Answer
}

// queryDNSKEYWithRRSIG queries zone's live DNSKEY RRset (DO bit set, the
// same query a validating resolver would send) and splits the answer
// into its DNSKEY records and its RRSIG(s) covering them -- used below
// to prove the RRSIG actually validates against what's really being
// served, not just that some RRSIG is present.
func queryDNSKEYWithRRSIG(t *testing.T, addr, zone string) (dnskeys []dns.RR, sigs []*dns.RRSIG) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(zone), dns.TypeDNSKEY)
	m.SetEdns0(4096, true)
	resp, _, err := new(dns.Client).Exchange(m, addr)
	if err != nil {
		t.Fatalf("querying %s DNSKEY: %v", zone, err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("querying %s DNSKEY: rcode = %s", zone, dns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		if sig, ok := rr.(*dns.RRSIG); ok {
			sigs = append(sigs, sig)
		} else {
			dnskeys = append(dnskeys, rr)
		}
	}
	return dnskeys, sigs
}

func writeTestZoneFile(t *testing.T, zone string) string {
	t.Helper()
	return writeZoneFileWithRecords(t, zone, 1, "www."+zone+" 300 IN A 203.0.113.10")
}

// writeZoneFileWithRecords writes a BIND-format zone file for zone with
// the given SOA serial and exactly the record lines given -- every
// content-changing push is a full publish-zone of the zone's complete,
// authoritative content (there is no partial/differential update
// command; see plugin/sazu/README.md's "Considered approaches for
// differential updates"), so a test driving several pushes in sequence
// must pass every record that should still exist at each step, not just
// a newly-added one.
func writeZoneFileWithRecords(t *testing.T, zone string, serial uint32, records ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "zone.txt")
	var buf strings.Builder
	fmt.Fprintf(&buf, "%s 3600 IN SOA ns1.%s hostmaster.%s %d 3600 900 604800 3600\n", zone, zone, zone, serial)
	fmt.Fprintf(&buf, "%s 3600 IN NS ns1.example.net.\n", zone)
	for _, r := range records {
		buf.WriteString(r)
		buf.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(buf.String()), 0o644); err != nil {
		t.Fatalf("writing zone file: %v", err)
	}
	return path
}

// TestE2EKSKFullLifecycle exercises the KSK use case end to end through
// the actual sazuctl CLI entry points against a real server: publish-
// trust onboarding (generating a KSK and ZSK together), a full content
// re-push adding a new record, and a full KSK rollover (rotate-key -role
// ksk) -- proving the ZSK it registered still authenticates content
// pushes afterward (a KSK rollover never touches existing ZSKs; see
// KeyRegistry.PinKSK) exactly as a real operator invoking these
// subcommands would experience it.
func TestE2EKSKFullLifecycle(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-ksk.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	newKSKPath := filepath.Join(dir, "new-ksk.private")

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}

	// publish-zone has no -key flag at all -- routine content pushes
	// never need or accept the KSK by construction, only -zsk-key.
	zoneFile := writeTestZoneFile(t, zone)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("publish-zone (onboarding content): %v", err)
	}
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the onboarded zone to be servable, got %d answers", len(answer))
	}

	withMail := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"mail."+zone+" 300 IN A 203.0.113.20",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", withMail, "-target", addr}); err != nil {
		t.Fatalf("publish-zone (re-push adding mail): %v", err)
	}
	if answer := queryA(t, addr, "mail."+zone); len(answer) != 1 {
		t.Fatalf("expected the re-pushed content to be servable, got %d answers", len(answer))
	}

	if err := runRotateKey([]string{
		"-zone", zone, "-role", "ksk",
		"-key", kskPath, "-new-key", newKSKPath,
		"-target", addr,
	}); err != nil {
		t.Fatalf("rotate-key -role ksk: %v", err)
	}

	// The ZSK publish-trust registered still authenticates content
	// pushes after the KSK rolls over.
	afterRotation := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"mail."+zone+" 300 IN A 203.0.113.20",
		"after-rotation."+zone+" 300 IN A 203.0.113.30",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", afterRotation, "-target", addr}); err != nil {
		t.Fatalf("publish-zone after KSK rotation: %v", err)
	}
	if answer := queryA(t, addr, "after-rotation."+zone); len(answer) != 1 {
		t.Fatalf("expected the post-rotation push's content to be servable, got %d answers", len(answer))
	}

	// The regression this whole test exists to guard, on top of what it
	// already checked above (functional content serving through a KSK
	// rollover): the rollover leaves the old KSK's own DNSKEY record
	// gone from what's served, and a live DNSKEY query's RRSIG actually
	// validates against the complete resulting set (new KSK + ZSK) --
	// not just "some RRSIG is present." See BuildKSKRolloverPush's doc
	// comment (plugin/sazu/push.go) for the bug this guards against: an
	// earlier version signed only the new KSK in isolation and never
	// deleted the old one, leaving a served DNSKEY RRset no RRSIG
	// actually covered.
	dnskeys, sigs := queryDNSKEYWithRRSIG(t, addr, zone)
	if len(dnskeys) != 2 {
		t.Fatalf("expected exactly 2 served DNSKEY records (new KSK + ZSK) after rollover, got %d: %+v", len(dnskeys), dnskeys)
	}
	for _, k := range dnskeys {
		if dk, ok := k.(*dns.DNSKEY); ok && dk.Flags&dns.SEP != 0 {
			newKSK, _, _, err := sazu.LoadOrGenerateKey(newKSKPath, zone, true, nil)
			if err != nil {
				t.Fatalf("re-loading the new KSK for comparison: %v", err)
			}
			if dk.PublicKey != newKSK.PublicKey {
				t.Fatalf("expected the served KSK to be the NEW one, found a different key -- the old KSK was never actually replaced")
			}
		}
	}
	if len(sigs) == 0 {
		t.Fatalf("expected at least one RRSIG(DNSKEY) among the answer")
	}
	if !anyRRSIGValidates(sigs, dnskeys) {
		t.Fatalf("expected some RRSIG(DNSKEY) to validate against the actually-served, complete post-rollover DNSKEY set")
	}
}

// anyRRSIGValidates reports whether any sig in sigs, verified against
// whichever record in rrset its own KeyTag names, actually validates
// against the complete rrset -- the real check a validating resolver
// performs, matching the signing key to the signature by key tag first
// rather than assuming a particular order or a single signer.
func anyRRSIGValidates(sigs []*dns.RRSIG, rrset []dns.RR) bool {
	for _, sig := range sigs {
		for _, rr := range rrset {
			dk, ok := rr.(*dns.DNSKEY)
			if !ok || dk.KeyTag() != sig.KeyTag {
				continue
			}
			if sig.Verify(dk, rrset) == nil {
				return true
			}
		}
	}
	return false
}

// TestE2EDecommissionZoneRemovesZoneAndAllowsReOnboarding exercises
// decommission-zone end to end through the actual sazuctl CLI entry
// points against a real server: -yes is required up front, the zone's
// content and keys are genuinely gone afterward (a query returns no
// answer and publish-zone with the old ZSK is refused), and the exact
// same zone name can be onboarded again from scratch afterward with no
// leftover state to conflict with it.
func TestE2EDecommissionZoneRemovesZoneAndAllowsReOnboarding(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-decommission.example."
	dir := filepath.Join(t.TempDir())
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	zoneFile := writeTestZoneFile(t, zone)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("publish-zone: %v", err)
	}
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the onboarded zone to be servable before decommissioning, got %d answers", len(answer))
	}

	if err := runDecommissionZone([]string{"-zone", zone, "-ksk-key", kskPath, "-target", addr}); err == nil {
		t.Fatalf("expected decommission-zone without -yes to be refused up front")
	}
	if err := runDecommissionZone([]string{"-zone", zone, "-ksk-key", kskPath, "-yes", "-target", addr}); err != nil {
		t.Fatalf("decommission-zone: %v", err)
	}

	if answer := queryA(t, addr, "www."+zone); len(answer) != 0 {
		t.Fatalf("expected no answer for a decommissioned zone, got %+v", answer)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-target", addr}); err == nil {
		t.Fatalf("expected the old ZSK to no longer authenticate anything after decommissioning")
	}

	// The exact same zone name onboards cleanly again, from scratch.
	newKSKPath := filepath.Join(dir, "new-ksk.private")
	newZSKPath := filepath.Join(dir, "new-zsk.private")
	if err := runPublishTrust([]string{"-zone", zone, "-key", newKSKPath, "-zsk-key", newZSKPath, "-target", addr}); err != nil {
		t.Fatalf("re-onboarding publish-trust after decommission: %v", err)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", newZSKPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("re-onboarding publish-zone after decommission: %v", err)
	}
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the re-onboarded zone to be servable, got %d answers", len(answer))
	}
}

// TestE2EPushZoneNSEC3FlagServesNSEC3NotNSEC exercises publish-zone's
// -denial-of-existence=nsec3/-nsec3-salt/-nsec3-opt-out flags end to end
// through the actual CLI entry point: proves the flag genuinely changes
// what the server ends up serving (RFC 5155 NSEC3, not plain NSEC), not
// just that runPublishZone accepts it without erroring.
// plugin/sazu/nsec3_test.go already covers RRSIG validity and
// closest-encloser/next-closer proof structure at the plugin-package
// level; this is the CLI's own black-box wiring, mirroring
// startTestServer/queryA's own level for every other flag in this file.
func TestE2EPushZoneNSEC3FlagServesNSEC3NotNSEC(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-nsec3.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	zoneFile := writeTestZoneFile(t, zone)

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	if err := runPublishZone([]string{
		"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile,
		"-denial-of-existence", "nsec3", "-nsec3-salt", "AABBCCDD", "-nsec3-opt-out",
		"-target", addr,
	}); err != nil {
		t.Fatalf("publish-zone -nsec3: %v", err)
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("does-not-exist."+zone), dns.TypeA)
	m.SetEdns0(4096, true)
	resp, _, err := new(dns.Client).Exchange(m, addr)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	var sawNSEC3, sawNSEC bool
	for _, rr := range resp.Ns {
		switch v := rr.(type) {
		case *dns.NSEC3:
			sawNSEC3 = true
			if v.Flags != 1 {
				t.Fatalf("NSEC3 Flags = %d, want 1 (-nsec3-opt-out)", v.Flags)
			}
		case *dns.NSEC:
			sawNSEC = true
		}
	}
	if !sawNSEC3 {
		t.Fatalf("expected NSEC3 record(s) in authority, got %+v", resp.Ns)
	}
	if sawNSEC {
		t.Fatalf("expected no plain NSEC records alongside NSEC3, got %+v", resp.Ns)
	}
}

// TestE2EPushZoneDefaultServesNSEC3 proves NSEC3 is what an ordinary
// publish-zone invocation with no NSEC-related flags at all produces --
// -nsec3 defaults to true, so this is the CLI's actual out-of-the-box
// behavior, not just what -nsec3 does when named explicitly (already
// covered above).
func TestE2EPushZoneDefaultServesNSEC3(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-nsec3-default.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	zoneFile := writeTestZoneFile(t, zone)

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("publish-zone (no NSEC-related flags): %v", err)
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("does-not-exist."+zone), dns.TypeA)
	m.SetEdns0(4096, true)
	resp, _, err := new(dns.Client).Exchange(m, addr)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	var sawNSEC3, sawNSEC bool
	for _, rr := range resp.Ns {
		switch rr.(type) {
		case *dns.NSEC3:
			sawNSEC3 = true
		case *dns.NSEC:
			sawNSEC = true
		}
	}
	if !sawNSEC3 {
		t.Fatalf("expected the default publish-zone push to serve NSEC3, got %+v", resp.Ns)
	}
	if sawNSEC {
		t.Fatalf("expected no plain NSEC records alongside the default NSEC3, got %+v", resp.Ns)
	}
}

// TestE2EPushZoneNSEC3FalseFallsBackToPlainNSEC proves
// -denial-of-existence=nsec is a working escape hatch back to plain
// NSEC now that NSEC3 is the default.
func TestE2EPushZoneNSEC3FalseFallsBackToPlainNSEC(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-nsec3-fallback.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	zoneFile := writeTestZoneFile(t, zone)

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-denial-of-existence", "nsec", "-target", addr}); err != nil {
		t.Fatalf("publish-zone -denial-of-existence=nsec: %v", err)
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("does-not-exist."+zone), dns.TypeA)
	m.SetEdns0(4096, true)
	resp, _, err := new(dns.Client).Exchange(m, addr)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	var sawNSEC3, sawNSEC bool
	for _, rr := range resp.Ns {
		switch rr.(type) {
		case *dns.NSEC3:
			sawNSEC3 = true
		case *dns.NSEC:
			sawNSEC = true
		}
	}
	if !sawNSEC {
		t.Fatalf("expected -denial-of-existence nsec to fall back to plain NSEC, got %+v", resp.Ns)
	}
	if sawNSEC3 {
		t.Fatalf("expected no NSEC3 records alongside the plain-NSEC fallback, got %+v", resp.Ns)
	}
}

// TestE2EZSKFullLifecycle exercises the ZSK use case end to end through
// the actual sazuctl CLI entry points: publish-trust onboarding
// (generating a KSK and ZSK together), a routine content push
// authenticated and signed by the ZSK alone (publish-zone never touches
// the KSK at all), retiring that ZSK (retire-zsk) and confirming it no
// longer authenticates anything, then registering a fresh replacement
// (add-zsk) and confirming publish-zone works again with it.
func TestE2EZSKFullLifecycle(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-zsk.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	newZSKPath := filepath.Join(dir, "new-zsk.private")

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}

	// The ZSK authenticates and signs a routine push entirely on its
	// own -- publish-zone never even accepts a KSK.
	zoneFile := writeTestZoneFile(t, zone)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("publish-zone authenticated by the ZSK: %v", err)
	}
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the ZSK-authenticated push's content to be servable, got %d answers", len(answer))
	}

	// The regression this test exists to guard, on top of publish-trust's
	// already-correct 2-key case: register a second ZSK (so the DNSKEY
	// RRset has 3 records, KSK + 2 ZSKs) and confirm a live query's
	// RRSIG actually validates against the complete served set -- an
	// earlier version signed only the newly added record in isolation,
	// which stopped validating the moment a zone had more than the
	// original KSK+ZSK pair. See BuildAddZSKPush's doc comment
	// (plugin/sazu/push.go).
	secondZSKPath := filepath.Join(dir, "second-zsk.private")
	if err := runAddZSK([]string{"-zone", zone, "-ksk-key", kskPath, "-zsk-key", secondZSKPath, "-target", addr}); err != nil {
		t.Fatalf("add-zsk (second ZSK): %v", err)
	}
	dnskeys, sigs := queryDNSKEYWithRRSIG(t, addr, zone)
	if len(dnskeys) != 3 {
		t.Fatalf("expected 3 served DNSKEY records (KSK + 2 ZSKs), got %d: %+v", len(dnskeys), dnskeys)
	}
	if !anyRRSIGValidates(sigs, dnskeys) {
		t.Fatalf("expected some RRSIG(DNSKEY) to validate against the complete 3-key served set after a second add-zsk")
	}

	// The first ZSK signed what is served: retiring it now would make the
	// zone bogus, so that needs -force.
	if err := runRetireZSK([]string{"-zone", zone, "-ksk-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("expected retire-zsk of the ZSK in use to be refused, got %v", err)
	}
	if err := runRetireZSK([]string{"-zone", zone, "-ksk-key", kskPath, "-zsk-key", zskPath, "-target", addr, "-force"}); err != nil {
		t.Fatalf("retire-zsk: %v", err)
	}

	// Retiring the first ZSK: the record is genuinely gone (not just a
	// database bookkeeping change -- see this test's own retirement
	// check below), and the RRSIG covering what remains (KSK + the
	// second ZSK) still validates.
	dnskeys, sigs = queryDNSKEYWithRRSIG(t, addr, zone)
	if len(dnskeys) != 2 {
		t.Fatalf("expected 2 served DNSKEY records (KSK + the second ZSK) after retiring the first, got %d: %+v", len(dnskeys), dnskeys)
	}
	for _, k := range dnskeys {
		if dk, ok := k.(*dns.DNSKEY); ok {
			retired, _, _, err := sazu.LoadOrGenerateKey(zskPath, zone, false, nil)
			if err != nil {
				t.Fatalf("re-loading the retired ZSK for comparison: %v", err)
			}
			if dk.PublicKey == retired.PublicKey {
				t.Fatalf("expected the retired ZSK's own record to no longer be served, found it still present")
			}
		}
	}
	if !anyRRSIGValidates(sigs, dnskeys) {
		t.Fatalf("expected some RRSIG(DNSKEY) to validate against the complete remaining 2-key served set after retire-zsk")
	}

	// The retired ZSK no longer authenticates anything.
	withAfterRetirement := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"after-retirement."+zone+" 300 IN A 198.51.100.2",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", withAfterRetirement, "-target", addr}); err == nil {
		t.Fatalf("expected a push authenticated by a retired ZSK to be rejected")
	}

	// A freshly registered ZSK works again.
	if err := runAddZSK([]string{"-zone", zone, "-ksk-key", kskPath, "-zsk-key", newZSKPath, "-target", addr}); err != nil {
		t.Fatalf("add-zsk (replacement): %v", err)
	}
	stillFine := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"still-fine."+zone+" 300 IN A 203.0.113.60",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", newZSKPath, "-zonefile", stillFine, "-target", addr}); err != nil {
		t.Fatalf("publish-zone with the replacement ZSK: %v", err)
	}
	if answer := queryA(t, addr, "still-fine."+zone); len(answer) != 1 {
		t.Fatalf("expected the replacement ZSK's push to be servable, got %d answers", len(answer))
	}
}

// TestE2ERotateKeyZSKRoleRegistersThenRetires proves rotate-key's -role
// zsk convenience path -- register a new ZSK, retire the old one -- end
// to end: the old ZSK stops authenticating and the new one does, with a
// single command instead of separate add-zsk/retire-zsk calls.
func TestE2ERotateKeyZSKRoleRegistersThenRetires(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-rotate-zsk.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	oldZSKPath := filepath.Join(dir, "old-zsk.private")
	newZSKPath := filepath.Join(dir, "new-zsk.private")

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", oldZSKPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	zoneFile := writeTestZoneFile(t, zone)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", oldZSKPath, "-zonefile", zoneFile, "-target", addr}); err != nil {
		t.Fatalf("publish-zone (onboarding content): %v", err)
	}

	if err := runRotateKey([]string{
		"-zone", zone, "-role", "zsk",
		"-key", kskPath, "-current-zsk-key", oldZSKPath, "-new-zsk-key", newZSKPath,
		"-target", addr,
	}); err != nil {
		t.Fatalf("rotate-key -role zsk: %v", err)
	}

	// The old key signed what is served, so it must still be registered.
	rotated := writeZoneFileWithRecords(t, zone, 1, "www."+zone+" 300 IN A 203.0.113.10")
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", newZSKPath, "-zonefile", rotated, "-target", addr}); err != nil {
		t.Fatalf("publish-zone with the new ZSK between the two runs: %v", err)
	}
	if err := runRotateKey([]string{
		"-zone", zone, "-role", "zsk",
		"-key", kskPath, "-current-zsk-key", oldZSKPath, "-new-zsk-key", newZSKPath,
		"-target", addr,
	}); err != nil {
		t.Fatalf("rotate-key -role zsk, second run: %v", err)
	}

	shouldFail := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"should-fail."+zone+" 300 IN A 198.51.100.3",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", oldZSKPath, "-zonefile", shouldFail, "-target", addr}); err == nil {
		t.Fatalf("expected the old ZSK to no longer authenticate after rotate-key -role zsk")
	}

	shouldSucceed := writeZoneFileWithRecords(t, zone, 1,
		"www."+zone+" 300 IN A 203.0.113.10",
		"should-succeed."+zone+" 300 IN A 203.0.113.70",
	)
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", newZSKPath, "-zonefile", shouldSucceed, "-target", addr}); err != nil {
		t.Fatalf("publish-zone with the new ZSK after rotation: %v", err)
	}
	if answer := queryA(t, addr, "should-succeed."+zone); len(answer) != 1 {
		t.Fatalf("expected the new ZSK's push to be servable, got %d answers", len(answer))
	}
}

// TestE2EInitZoneThenPublishZoneWithYAML exercises the "how do I even get
// a zone file to push" onboarding path end to end: init-zone writes a
// starter YAML zone definition, and publish-zone accepts it directly as
// -zonefile (no separate conversion step) -- proving the YAML front end
// (zoneyaml.go) produces real, servable zone content through the actual
// CLI commands a customer would run.
func TestE2EInitZoneThenPublishZoneWithYAML(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-yaml-zone.example."
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "zone.yaml")
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")

	if err := runInitZone([]string{"-zone", zone, "-out", yamlPath}); err != nil {
		t.Fatalf("init-zone: %v", err)
	}
	if _, err := os.Stat(yamlPath); err != nil {
		t.Fatalf("expected init-zone to create %s: %v", yamlPath, err)
	}

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", yamlPath, "-target", addr}); err != nil {
		t.Fatalf("publish-zone with a YAML zonefile: %v", err)
	}

	// The starter template's own example records (www and mail) should
	// be exactly what got onboarded.
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the YAML template's www record to be servable, got %d answers", len(answer))
	}
	if answer := queryA(t, addr, "mail."+zone); len(answer) != 1 {
		t.Fatalf("expected the YAML template's mail record to be servable, got %d answers", len(answer))
	}
}

// TestE2EInitZoneRefusesToOverwriteExistingFile proves init-zone
// doesn't silently clobber a file a customer may have already started
// editing.
func TestE2EInitZoneRefusesToOverwriteExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.yaml")
	if err := os.WriteFile(path, []byte("not a zone definition"), 0o644); err != nil {
		t.Fatalf("writing pre-existing file: %v", err)
	}
	if err := runInitZone([]string{"-zone", "example.org.", "-out", path}); err == nil {
		t.Fatalf("expected init-zone to refuse overwriting an existing file")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "not a zone definition" {
		t.Fatalf("expected the existing file to survive untouched, got %q err=%v", data, err)
	}
}

// TestE2EZoneConvertProducesAPushableZoneFile proves zone-convert's
// output isn't just plausible-looking text -- publish-zone can load and
// push the exact BIND-format file it produces from a YAML source.
func TestE2EZoneConvertProducesAPushableZoneFile(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-zone-convert.example."
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "zone.yaml")
	zonePath := filepath.Join(dir, "zone.zone")
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")

	if err := runInitZone([]string{"-zone", zone, "-out", yamlPath}); err != nil {
		t.Fatalf("init-zone: %v", err)
	}
	if err := runZoneConvert([]string{"-in", yamlPath, "-out", zonePath}); err != nil {
		t.Fatalf("zone-convert: %v", err)
	}

	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", zonePath, "-target", addr}); err != nil {
		t.Fatalf("publish-zone with the converted BIND zone file: %v", err)
	}
	if answer := queryA(t, addr, "www."+zone); len(answer) != 1 {
		t.Fatalf("expected the converted zone file's www record to be servable, got %d answers", len(answer))
	}
}

// TestE2EContactCarriesTheZoneVersion: contact is a control change, so
// it needs the zone's current version -- read from -target, or given
// with -zone-version for signing offline -- and a stale one is refused.
func TestE2EContactCarriesTheZoneVersion(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-contact.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}

	if err := runContact([]string{"-zone", zone, "-key", kskPath, "-address", "mailto:ops@example.org"}); err == nil {
		t.Fatalf("expected contact with neither -target nor -zone-version to be refused up front")
	}
	if err := runContact([]string{"-zone", zone, "-key", kskPath, "-address", "mailto:ops@example.org", "-zone-version", "1"}); err != nil {
		t.Fatalf("offline signing with -zone-version: %v", err)
	}
	err := runContact([]string{"-zone", zone, "-key", kskPath, "-address", "mailto:ops@example.org", "-zone-version", "0", "-target", addr})
	if err == nil || !strings.Contains(err.Error(), "version changed") {
		t.Fatalf("expected a stale -zone-version to be denied as such, got %v", err)
	}
	if err := runContact([]string{"-zone", zone, "-key", kskPath, "-address", "mailto:ops@example.org", "-target", addr}); err != nil {
		t.Fatalf("contact: %v", err)
	}
	// The version moved on, so the same explicit version is now stale.
	if err := runContact([]string{"-zone", zone, "-key", kskPath, "-clear", "-zone-version", "1", "-target", addr}); err == nil {
		t.Fatalf("expected a change signed for an already-used version to be refused")
	}
}

// TestE2ELostOldKeyRolloverIsHeldAndCanBeCancelled: without the old KSK
// (-lost-old-key) a rollover is only recorded as pending; the current
// KSK holder can cancel it with cancel-rollover.
func TestE2ELostOldKeyRolloverIsHeldAndCanBeCancelled(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-lost-key.example."
	dir := t.TempDir()
	kskPath := filepath.Join(dir, "ksk.private")
	zskPath := filepath.Join(dir, "zsk.private")
	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}

	newKSKPath := filepath.Join(dir, "new-ksk.private")
	err := runRotateKey([]string{"-zone", zone, "-role", "ksk", "-lost-old-key", "-new-key", newKSKPath, "-target", addr})
	if err == nil || !strings.Contains(err.Error(), "pending") || !strings.Contains(err.Error(), "not before") {
		t.Fatalf("expected the DS-only rollover to be held as pending with its completion time, got %v", err)
	}
	if err := runCancelRollover([]string{"-zone", zone, "-ksk-key", kskPath, "-target", addr}); err != nil {
		t.Fatalf("cancel-rollover: %v", err)
	}
	// The original KSK still manages the zone.
	if err := runContact([]string{"-zone", zone, "-key", kskPath, "-address", "mailto:ops@example.org", "-target", addr}); err != nil {
		t.Fatalf("contact with the original KSK after cancelling: %v", err)
	}
}

// TestE2ERenewKeys: renew-keys replaces the KSK's signature over the DNSKEY
// RRset, and nothing else.
func TestE2ERenewKeys(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-renew.example."
	dir := t.TempDir()
	kskPath, zskPath := filepath.Join(dir, "ksk.private"), filepath.Join(dir, "zsk.private")
	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	keysBefore, _ := queryDNSKEYWithRRSIG(t, addr, zone)
	before, ok := keySignatureExpiry(addr, zone)
	if !ok {
		t.Fatal("no RRSIG(DNSKEY) served")
	}
	if err := runRenewKeys([]string{"-zone", zone, "-ksk-key", kskPath, "-target", addr, "-validity", "2160h"}); err != nil {
		t.Fatalf("renew-keys: %v", err)
	}
	after, _ := keySignatureExpiry(addr, zone)
	if after.Sub(before) < 50*24*time.Hour {
		t.Fatalf("expected a signature valid for 90 days, expiry went from %s to %s", before, after)
	}
	keysAfter, sigs := queryDNSKEYWithRRSIG(t, addr, zone)
	if len(keysAfter) != len(keysBefore) || !anyRRSIGValidates(sigs, keysAfter) {
		t.Fatalf("expected the same, validly signed DNSKEY set, got %+v", keysAfter)
	}
	// The ZSK can't.
	if err := runRenewKeys([]string{"-zone", zone, "-ksk-key", zskPath, "-target", addr}); err == nil {
		t.Fatal("expected renew-keys with a key that isn't the KSK to fail")
	}
}

// TestE2EPublishLargeZone: a zone that doesn't fit one DNS message is sent in
// segments and appears as a whole.
func TestE2EPublishLargeZone(t *testing.T) {
	addr := startTestServer(t)
	zone := "e2e-large.example."
	dir := t.TempDir()
	kskPath, zskPath := filepath.Join(dir, "ksk.private"), filepath.Join(dir, "zsk.private")
	if err := runPublishTrust([]string{"-zone", zone, "-key", kskPath, "-zsk-key", zskPath, "-target", addr}); err != nil {
		t.Fatalf("publish-trust: %v", err)
	}
	var recs []string
	for i := range 700 {
		recs = append(recs, fmt.Sprintf("host%d.%s 300 IN A 192.0.2.%d", i, zone, i%250+1))
	}
	if err := runPublishZone([]string{"-zone", zone, "-zsk-key", zskPath, "-zonefile", writeZoneFileWithRecords(t, zone, 1, recs...), "-target", addr}); err != nil {
		t.Fatalf("publish-zone: %v", err)
	}
	for _, name := range []string{"host0.", "host350.", "host699."} {
		if len(queryA(t, addr, name+zone)) != 1 {
			t.Fatalf("%s%s is not served", name, zone)
		}
	}
}
