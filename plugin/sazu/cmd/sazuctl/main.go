// Command sazuctl is the zone owner's SAZU client. Every subcommand
// builds an RFC 2136 UPDATE, signs it with SIG(0) (RFC 2931), checks the
// signature, and either sends it to -target -- over TCP by default, UDP
// with -udp where the server allows it, or DNS over HTTPS (RFC 8484) for
// an https:// target; see signSelfVerifyAndSend -- or prints it.
package main

import (
	"bytes"
	"crypto/ed25519"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/coredns/coredns/plugin/pkg/doh"
	"github.com/coredns/coredns/plugin/sazu"

	"github.com/miekg/dns"
)

// guidanceFS embeds every long, user-facing explanatory text this tool
// prints -- the onboarding-denied diagnostics and the KSK/ZSK rotation
// decision below -- as separate template files under guidance/, rather
// than as long chains of fmt.Println calls in this source file. They are
// still fully compiled into the sazuctl binary (go:embed copies their
// contents into the binary at build time, so nothing needs to ship or be
// installed alongside it) -- separating them out just keeps this file's
// actual logic legible, and keeps this occasionally quite long prose
// editable on its own, independent of the code that decides when to show
// it. See guidance/*.txt for the actual wording.
//
//go:embed guidance/*.txt
var guidanceFS embed.FS

// guidanceTemplates is parsed once at startup; ExecuteTemplate below
// just selects which named template (one per file, declared via that
// file's own {{define "name"}}) to render for a given situation.
// template.Must panics if a guidance file has a syntax error -- exactly
// the outcome wanted for a bug that would otherwise silently ship a
// blank or truncated message to a real customer.
var guidanceTemplates = template.Must(template.ParseFS(guidanceFS, "guidance/*.txt"))

// zoneFS embeds the starter zone-definition templates init-zone writes
// out (one YAML, one plain BIND zone file), for the same reason
// guidanceFS does: real, occasionally-edited prose kept in its own file
// rather than a long chain of fmt.Fprintf calls, still fully compiled
// into the binary via go:embed.
//
//go:embed templates/*.tmpl
var zoneFS embed.FS

var zoneTemplates = template.Must(template.ParseFS(zoneFS, "templates/*.tmpl"))

// zoneTemplateData is the template data for both templates/*.tmpl
// files.
type zoneTemplateData struct {
	Zone      string // fully qualified, trailing dot (e.g. "example.org.")
	ZoneNoDot string // same, without the trailing dot
	FileName  string // the path init-zone is about to write, for the "push it like this" hint
	Serial    uint32 // today's date as YYYYMMDD00 (zone.bind.tmpl only -- a raw zone file has no "auto")
}

// printGuidance renders the named embedded template to stdout. A
// rendering error here is a bug in a guidance file, not a runtime
// condition this tool's own users can hit or need to react to, so it's
// reported plainly to stderr rather than treated as a command failure.
func printGuidance(name string, data any) {
	if err := guidanceTemplates.ExecuteTemplate(os.Stdout, name, data); err != nil {
		fmt.Fprintf(os.Stderr, "sazuctl: internal error rendering guidance %q: %v\n", name, err)
	}
}

// dsGuidanceData is the template data shared by no-ds.txt,
// unknown-signer.txt, and registrar-key-fields.txt (the DS/key-fields
// block those two both include).
type dsGuidanceData struct {
	Zone          string
	Owner         string
	KeyTag        uint16
	Algorithm     uint8
	AlgorithmName string
	DigestType    uint8
	Digest        string
	KeyTypeValue  uint16
	KeyTypeLabel  string
	PublicKeyB64  string
}

func dsGuidanceDataFor(zone string, key *dns.DNSKEY) dsGuidanceData {
	ds := key.ToDS(dns.SHA256)
	return dsGuidanceData{
		Zone: zone, Owner: key.Hdr.Name,
		KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, AlgorithmName: algorithmLabel(key.Algorithm),
		DigestType: ds.DigestType, Digest: ds.Digest,
		KeyTypeValue: key.Flags, KeyTypeLabel: keyTypeLabel(key.Flags),
		PublicKeyB64: key.PublicKey,
	}
}

// safeUDPPushSize is the largest push sent over UDP with -udp; anything
// larger goes over TCP. It is 512 bytes (RFC 1035 §4.2.1) because a
// CoreDNS UDP listener reads requests into a buffer of that size (the
// EDNS(0) UDP payload size advertises what the *sender* can receive, not
// what the server reads), so a larger datagram arrives truncated and is
// answered with FORMERR. Signed zone content also easily exceeds the
// path MTU and gets fragmented; TCP (RFC 7766) has neither problem.
const safeUDPPushSize = 512

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "ds":
		err = runDS(os.Args[2:])
	case "publish-trust":
		err = runPublishTrust(os.Args[2:])
	case "publish-zone":
		err = runPublishZone(os.Args[2:])
	case "contact":
		err = runContact(os.Args[2:])
	case "add-zsk":
		err = runAddZSK(os.Args[2:])
	case "retire-zsk":
		err = runRetireZSK(os.Args[2:])
	case "rotate-key":
		err = runRotateKey(os.Args[2:])
	case "renew-keys":
		err = runRenewKeys(os.Args[2:])
	case "cancel-rollover":
		err = runCancelRollover(os.Args[2:])
	case "decommission-zone":
		err = runDecommissionZone(os.Args[2:])
	case "init-zone":
		err = runInitZone(os.Args[2:])
	case "zone-convert":
		err = runZoneConvert(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sazuctl: error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sazuctl <keygen|ds|init-zone|zone-convert|publish-trust|publish-zone|contact|add-zsk|retire-zsk|rotate-key|renew-keys|cancel-rollover|decommission-zone> [flags]")
	fmt.Fprintln(os.Stderr, "  sazuctl init-zone -zone <zone> [-out <path>] [-format yaml|bind]")
	fmt.Fprintln(os.Stderr, "  sazuctl zone-convert -in <path.yaml> -out <path.zone> [-zone <zone>]")
	fmt.Fprintln(os.Stderr, "  sazuctl keygen -out <path> [-zone <owner>] [-role ksk|zsk] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl ds -zone <zone> -key <path> [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl publish-trust -zone <zone> -key <path> -zsk-key <path> [-target host:port|url] [-key-passphrase-file <path>] [-zsk-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl publish-zone -zone <zone> -zsk-key <path> -zonefile <path> [-previous-serial N] [-keep-serial] [-denial-of-existence nsec3|nsec] [-nsec3-iterations N] [-nsec3-salt HEX] [-nsec3-opt-out] [-target host:port|url] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl contact -zone <zone> -key <path> [-address mailto:you@example.org]... [-clear] [-udp] [-target host:port|url] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl add-zsk -zone <zone> -ksk-key <path> -zsk-key <path> -target host:port|url [-udp] [-key-passphrase-file <path>] [-zsk-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl retire-zsk -zone <zone> -ksk-key <path> -zsk-key <path> -target host:port|url [-force] [-udp] [-key-passphrase-file <path>] [-zsk-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl renew-keys -zone <zone> -ksk-key <path> -target host:port|url [-validity 720h] [-udp] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl rotate-key -zone <zone> [-role ksk|zsk] -target host:port|url [-udp (role zsk only)] ... (run with no -role for an explanation of the choice)")
	fmt.Fprintln(os.Stderr, "  sazuctl cancel-rollover -zone <zone> -ksk-key <path> [-target host:port|url] [-zone-version N] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr, "  sazuctl decommission-zone -zone <zone> -ksk-key <path> -yes [-target host:port|url] [-key-passphrase-file <path>]")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "-key-passphrase-file encrypts/decrypts the key file at rest (§11.6); omit it for a plain BIND-format key file (the default).")
	fmt.Fprintln(os.Stderr, "-target accepts an https:// URL to push over DNS over HTTPS (RFC 8484) instead of TCP. Required (not optional) for add-zsk, retire-zsk, renew-keys, and rotate-key: each needs to query the zone's current DNSKEY set live before it can correctly re-sign the complete resulting set -- see fetchCurrentDNSKEYs' own doc comment.")
	fmt.Fprintln(os.Stderr, "TCP is the default and always used for push/publish-trust/publish-zone/rotate-key -role ksk (a compliant server refuses those over UDP regardless of size); -udp, where offered, opts other pushes back into UDP, falling back to TCP with a warning if the push is too large for one safe datagram.")
	fmt.Fprintln(os.Stderr, "-denial-of-existence (publish-zone) picks the authenticated denial-of-existence proof for this push: nsec3 (the default) additionally hides the zone's name set from enumeration; nsec falls back to plain RFC 4034 NSEC. -nsec3-iterations and -nsec3-salt (hex, e.g. AABBCCDD) default to RFC 9276's current guidance (0, none) if omitted, and -nsec3-opt-out sets the Opt-Out flag; all three are ignored under -denial-of-existence=nsec.")
	fmt.Fprintln(os.Stderr, "-zonefile (publish-zone) accepts a YAML zone definition (.yaml/.yml) as a drop-in alternative to a raw zone file -- see 'sazuctl init-zone' to create a starter one.")
	fmt.Fprintln(os.Stderr, "decommission-zone permanently removes a zone -- its KSK, every ZSK, all content, and its contact registration -- from the server; -yes is required as an explicit confirmation, and -ksk-key must already be the zone's own real KSK (never generated here).")
	fmt.Fprintln(os.Stderr, "A zone's KSK and ZSK are generated together, once, by 'sazuctl publish-trust': the KSK anchors the chain of trust at your registrar (see 'sazuctl ds') and is needed again only to change the zone's keys or contact, and to run 'sazuctl renew-keys' before its signature over the DNSKEY RRset expires (30 days by default); the ZSK it registers alongside it authenticates and signs every routine 'sazuctl publish-zone' push from then on. See keys.go's KeyRole doc comment (plugin/sazu) for the reasoning.")
	fmt.Fprintln(os.Stderr, "There is no partial/differential update command: publish-zone's zone file is the zone's complete, authoritative content, and every change -- however small -- is a fresh full push of the whole thing. See plugin/sazu/README.md's \"Considered approaches for differential updates\" for why.")
}

// addPassphraseFlag registers the -key-passphrase-file flag every
// subcommand that touches a private key file shares: §11.6 key custody
// is opt-in and works the same for all of them: with this flag the key
// file is read and written encrypted (sazu.SaveEncryptedPrivateKey),
// without it it is a plain BIND-format file.
func addPassphraseFlag(fs *flag.FlagSet) *string {
	return fs.String("key-passphrase-file", "",
		"path to a file whose contents (trimmed of a trailing newline) are the passphrase to "+
			"encrypt/decrypt -key/-out with. Omit for a plain, unencrypted key file (the default).")
}

// addUDPFlag registers the -udp flag every push-capable subcommand that
// CAN safely use UDP shares (never on push, publish-trust, or rotate-key
// -role ksk -- those always build a first-contact- or KSK-rollover-
// shaped push, which a compliant server refuses over UDP outright
// regardless of size; see SEC-01, and signSelfVerifyAndSend's own doc
// comment for the full reasoning). Off by default: TCP is the right
// default for a one-shot administrative push like any of these -- it
// always works regardless of message size or path MTU, at the cost of
// one extra round trip a real operator never notices. Give -udp only
// for a specific reason to prefer it (testing a server's UDP-specific
// behavior, or a network path where only UDP/53 is reachable); a push
// too large for one safe UDP datagram still goes out over TCP
// regardless, with a warning explaining why.
func addUDPFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("udp", false,
		"attempt UDP instead of the default TCP for a host:port target. Falls back to TCP with a "+
			"warning if the push is too large for one safe UDP datagram; never honored for a first-contact "+
			"or KSK-rollover push (push, publish-trust, rotate-key -role ksk), which a compliant server always "+
			"refuses over UDP regardless -- those three don't offer this flag at all.")
}

// readPassphraseFile reads the passphrase addPassphraseFlag's flag points
// at, or returns nil (meaning "unencrypted") if path is empty.
func readPassphraseFile(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading -key-passphrase-file: %w", err)
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return nil, fmt.Errorf("-key-passphrase-file %s is empty", path)
	}
	return data, nil
}

// stringSliceFlag collects a repeatable -flag value1 -flag value2 ... into
// a slice, since the standard flag package has no built-in repeatable
// string flag type.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// addRoleFlag registers the -role flag every subcommand that generates
// or identifies a key by its DNSSEC role shares. Defaults to "ksk" --
// every zone needs exactly one of those and it's what every pre-ZSK
// version of this tool always generated, so a caller that never passes
// this flag sees no behavior change. See keys.go's KeyRole doc comment
// (plugin/sazu) for what the optional "zsk" role is for.
func addRoleFlag(fs *flag.FlagSet) *string {
	return fs.String("role", "ksk", `key role: "ksk" (default -- every zone needs exactly one) or "zsk" (optional, see 'sazuctl rotate-key')`)
}

func parseRoleFlag(role string) (ksk bool, err error) {
	switch role {
	case "ksk":
		return true, nil
	case "zsk":
		return false, nil
	default:
		return false, fmt.Errorf(`-role must be "ksk" or "zsk", got %q`, role)
	}
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "path to write the new key to")
	zone := fs.String("zone", "example.org", "owner name for the key (cosmetic until push)")
	role := addRoleFlag(fs)
	passphraseFile := addPassphraseFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	ksk, err := parseRoleFlag(*role)
	if err != nil {
		return err
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}

	key, priv, err := sazu.GenerateEd25519Key(*zone, ksk)
	if err != nil {
		return err
	}
	if passphrase != nil {
		err = sazu.SaveEncryptedPrivateKey(*out, key, priv, passphrase)
	} else {
		err = sazu.SavePrivateKey(*out, key, priv)
	}
	if err != nil {
		return err
	}
	printKeyInfo(*out, key)
	if passphrase != nil {
		fmt.Println("(encrypted at rest with the given passphrase)")
	}
	return nil
}

func runDS(args []string) error {
	fs := flag.NewFlagSet("ds", flag.ExitOnError)
	zone := fs.String("zone", "", "zone this key is for")
	keyPath := fs.String("key", "", "path to the Ed25519 key (created if missing)")
	passphraseFile := addPassphraseFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *keyPath == "" {
		return fmt.Errorf("-zone and -key are required")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}

	key, _, generated, err := sazu.LoadOrGenerateKey(*keyPath, *zone, true, passphrase)
	if err != nil {
		return err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "No key found at %s -- generated a new one.\n", *keyPath)
	}

	ds := key.ToDS(dns.SHA256)
	fmt.Printf("DS record for %s -- give this to your registrar/parent zone:\n\n", *zone)
	fmt.Printf("  %s IN DS %d %d %d %s\n\n", key.Hdr.Name, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)
	fmt.Printf("  key tag:     %d\n", ds.KeyTag)
	fmt.Printf("  algorithm:   %d (%s)\n", ds.Algorithm, algorithmLabel(key.Algorithm))
	fmt.Printf("  digest type: %d (SHA-256)\n", ds.DigestType)
	fmt.Printf("  digest:      %s\n\n", ds.Digest)
	fmt.Println("Some registrars (e.g. AWS Route 53) ask for the raw public key")
	fmt.Println("and its flags instead of, or in addition to, a DS record:")
	fmt.Println()
	fmt.Printf("  public key type: %d (%s)\n", key.Flags, keyTypeLabel(key.Flags))
	fmt.Printf("  public key:      %s\n", key.PublicKey)
	return nil
}

// runInitZone writes a starter zone definition for -zone to disk --
// answering "how do I even get a zone file to push" for a domain with
// no existing one, without inventing anything: the YAML form (the
// default) is a friendlier front end for exactly the same content a
// real zone file carries (see zoneyaml.go's own doc comment), and the
// bind form is a real, directly hand-editable zone file with the same
// starter content. Refuses to overwrite an existing file at -out,
// rather than silently discarding whatever a customer may have already
// started writing there.
func runInitZone(args []string) error {
	fs := flag.NewFlagSet("init-zone", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to create a starter file for")
	out := fs.String("out", "", "path to write the new zone definition to (default: <zone>.yaml, or <zone>.zone with -format bind)")
	format := fs.String("format", "yaml",
		`starter file format: "yaml" (recommended -- friendlier SOA serial/email handling, see zone-convert) or `+
			`"bind" (a raw zone file, if you'd rather hand-edit that directly)`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" {
		return fmt.Errorf("-zone is required")
	}
	zoneFqdn := dns.Fqdn(*zone)
	zoneNoDot := strings.TrimSuffix(zoneFqdn, ".")

	var ext, templateName string
	switch *format {
	case "yaml":
		ext, templateName = ".yaml", "zone.yaml.tmpl"
	case "bind":
		ext, templateName = ".zone", "zone.bind.tmpl"
	default:
		return fmt.Errorf(`-format must be "yaml" or "bind", got %q`, *format)
	}
	path := *out
	if path == "" {
		path = zoneNoDot + ext
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists -- refusing to overwrite it; remove it first or pass a different -out", path)
	} else if !os.IsNotExist(err) {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	data := zoneTemplateData{Zone: zoneFqdn, ZoneNoDot: zoneNoDot, FileName: path, Serial: dateSerial(time.Now().UTC())}
	if err := zoneTemplates.ExecuteTemplate(f, templateName, data); err != nil {
		f.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return err
	}

	fmt.Printf("Created a starter %s zone definition for %s at %s\n", *format, zoneFqdn, path)
	fmt.Println("Edit it to add your own records, then establish trust and push it:")
	fmt.Printf("  sazuctl publish-trust -zone %s -key <your-key> -zsk-key <your-zsk> -target <host:port>\n", zoneFqdn)
	fmt.Printf("  sazuctl publish-zone -zone %s -zsk-key <your-zsk> -zonefile %s -target <host:port>\n", zoneFqdn, path)
	return nil
}

// runZoneConvert materializes a YAML zone definition as a real
// BIND-format zone file -- for a customer who wants to keep both under
// version control (the YAML as the source of truth, the generated zone
// file as what actually gets reviewed/diffed the way a real DNS change
// normally is), or who just wants to inspect exactly what publish-zone
// would build from a given YAML file without pushing anything.
// publish-zone itself never needs this step -- it accepts a .yaml/.yml
// -zonefile directly (see loadZoneSource).
func runZoneConvert(args []string) error {
	fs := flag.NewFlagSet("zone-convert", flag.ExitOnError)
	in := fs.String("in", "", "path to a YAML zone definition")
	out := fs.String("out", "", "path to write the generated BIND-format zone file to")
	zone := fs.String("zone", "", `zone name, if not already set in the YAML file's own "zone" field`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *out == "" {
		return fmt.Errorf("-in and -out are required")
	}

	soa, rrs, err := loadYAMLZone(*in, *zone)
	if err != nil {
		return err
	}

	var buf strings.Builder
	fmt.Fprintf(&buf, "%s\n", soa.String())
	for _, rr := range rrs {
		fmt.Fprintf(&buf, "%s\n", rr.String())
	}
	if err := os.WriteFile(*out, []byte(buf.String()), 0o644); err != nil { //nolint:gosec // G306: a zone file is public data, meant to be read by a name server
		return err
	}
	fmt.Printf("Wrote %d record(s) (SOA included) from %s to %s\n", len(rrs)+1, *in, *out)
	return nil
}

// loadOptionalZSK loads the key -zsk-key names, if given, erroring
// clearly (never auto-generating) if the path doesn't exist. Returns
// nil, nil, nil if path is empty.
func loadOptionalZSK(path, passphraseFilePath, zone string) (*dns.DNSKEY, ed25519.PrivateKey, error) {
	if path == "" {
		return nil, nil, nil
	}
	passphrase, err := readPassphraseFile(passphraseFilePath)
	if err != nil {
		return nil, nil, err
	}
	priv, err := sazu.LoadPrivateKey(path, passphrase)
	if err != nil {
		return nil, nil, fmt.Errorf("-zsk-key %s: %w (a ZSK must already be registered with 'sazuctl add-zsk' -- this flag never generates one)", path, err)
	}
	return sazu.DNSKEYFor(zone, priv, false), priv, nil
}

// runPublishTrust establishes (or re-establishes) a zone's KSK/ZSK trust
// relationship: it generates a KSK and a ZSK together (or loads them if
// they already exist) and presents both in one KSK-authenticated,
// content-free push (see sazu.BuildTrustPush). This is the one operation
// that ever needs the KSK after initial onboarding -- every routine push
// from here on is 'sazuctl publish-zone', authenticated and signed by
// the ZSK alone, never touching the KSK. See keys.go's KeyRole doc
// comment (plugin/sazu) for the reasoning behind the split.
func runPublishTrust(args []string) error {
	fs := flag.NewFlagSet("publish-trust", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to establish (or re-establish) KSK/ZSK trust for")
	kskPath := fs.String("key", "", "path to the Ed25519 KSK (created if missing)")
	zskPath := fs.String("zsk-key", "", "path to the Ed25519 ZSK (created alongside the KSK if missing)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	passphraseFile := addPassphraseFlag(fs)
	zskPassphraseFile := fs.String("zsk-key-passphrase-file", "", "like -key-passphrase-file, but for -zsk-key")
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" || *zskPath == "" {
		return fmt.Errorf("-zone, -key, and -zsk-key are required")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	ksk, kskPriv, generated, err := sazu.LoadOrGenerateKey(*kskPath, *zone, true, passphrase)
	if err != nil {
		return err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "No KSK found at %s -- generated a new one.\n", *kskPath)
	}
	printKeyInfo(*kskPath, ksk)

	zskPassphrase, err := readPassphraseFile(*zskPassphraseFile)
	if err != nil {
		return err
	}
	zsk, _, generated, err := sazu.LoadOrGenerateKey(*zskPath, *zone, false, zskPassphrase)
	if err != nil {
		return err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "No ZSK found at %s -- generated a new one.\n", *zskPath)
	}
	printKeyInfo(*zskPath, zsk)

	m, err := sazu.BuildTrustPush(*zone, ksk, kskPriv, zsk)
	if err != nil {
		return err
	}
	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, true); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	fmt.Println("Requesting trust: this KSK becomes the zone's chain-of-trust anchor (its DS must be at your registrar -- see 'sazuctl ds'), and the ZSK authenticates and signs every routine 'sazuctl publish-zone' push.")
	if err := signSelfVerifyAndSend(*zone, wire, ksk, *target, false); err != nil {
		return err
	}
	fmt.Printf("Keep the KSK offline, but run 'sazuctl renew-keys' with it before %s: its signature over the zone's keys expires then, and the zone stops validating.\n",
		time.Now().Add(sazu.DefaultSignatureValidity).UTC().Format(time.DateOnly))
	return nil
}

// runPublishZone sends a zone's complete, authoritative content,
// authenticated and signed entirely by its ZSK -- 'sazuctl publish-trust'
// must have already registered that ZSK (a fresh KSK-only zone has none
// yet). Never touches the KSK or sends a DNSKEY of any kind: trust is a
// separate, already-established fact by the time this runs.
func runPublishZone(args []string) error {
	fs := flag.NewFlagSet("publish-zone", flag.ExitOnError)
	zone := fs.String("zone", "", "zone being pushed")
	zskPath := fs.String("zsk-key", "", "path to the ZSK already registered via 'sazuctl publish-trust'")
	zskPassphraseFile := addPassphraseFlag(fs)
	zoneFile := fs.String("zonefile", "", "path to a BIND-format zone file for -zone, or a YAML zone definition (.yaml/.yml -- see 'sazuctl init-zone')")
	previousSerial := fs.Uint64("previous-serial", 0,
		"SOA serial you last saw published for this zone, to guard against a stale push (RFC 2136 §2.4.2). Omit (0) if this is the zone's first content push.")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	denialOfExistence := fs.String("denial-of-existence", "nsec3", "authenticated denial-of-existence proof to use for this push: nsec3 (default) or nsec")
	nsec3Iterations := fs.Uint("nsec3-iterations", 0, "NSEC3 hash iterations (RFC 9276: 0 is current guidance; ignored unless -denial-of-existence=nsec3)")
	nsec3Salt := fs.String("nsec3-salt", "", "NSEC3 salt, hex-encoded (RFC 9276: none is current guidance; ignored unless -denial-of-existence=nsec3)")
	nsec3OptOut := fs.Bool("nsec3-opt-out", false, "set the NSEC3 Opt-Out flag (ignored unless -denial-of-existence=nsec3)")
	keepSerial := fs.Bool("keep-serial", false,
		"publish the zone file's SOA serial as-is, even if -target already serves the same or a newer one (the server will then refuse the push with ERR_STALE_SERIAL)")
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *zskPath == "" || *zoneFile == "" {
		return fmt.Errorf("-zone, -zsk-key, and -zonefile are required")
	}
	if *denialOfExistence != "nsec3" && *denialOfExistence != "nsec" {
		return fmt.Errorf("-denial-of-existence must be nsec3 or nsec, got %q", *denialOfExistence)
	}
	if _, err := hex.DecodeString(*nsec3Salt); *denialOfExistence == "nsec3" && err != nil {
		return fmt.Errorf("-nsec3-salt must be hex-encoded: %w", err)
	}
	if len(*nsec3Salt) > 2*math.MaxUint8 {
		return fmt.Errorf("-nsec3-salt must be at most %d bytes (RFC 5155 §3.1.5)", math.MaxUint8)
	}
	if *nsec3Iterations > math.MaxUint16 {
		return fmt.Errorf("-nsec3-iterations must be at most %d", math.MaxUint16)
	}
	if *previousSerial > math.MaxUint32 {
		return fmt.Errorf("-previous-serial must be at most %d", uint64(math.MaxUint32))
	}
	zskPassphrase, err := readPassphraseFile(*zskPassphraseFile)
	if err != nil {
		return err
	}
	zskPriv, err := sazu.LoadPrivateKey(*zskPath, zskPassphrase)
	if err != nil {
		return fmt.Errorf("-zsk-key %s: %w (register one first with 'sazuctl publish-trust')", *zskPath, err)
	}
	zsk := sazu.DNSKEYFor(*zone, zskPriv, false)
	printKeyInfo(*zskPath, zsk)

	soa, rrs, err := loadZoneSource(*zoneFile, *zone)
	if err != nil {
		return err
	}
	fmt.Printf("Loaded %s: SOA serial %d, %d other record(s)\n", *zoneFile, soa.Serial, len(rrs))

	// The server only accepts a push whose SOA serial is newer (RFC 1982)
	// than the one it serves. A zone file edited without bumping its
	// serial -- or a YAML "serial: auto" pushed twice on the same day --
	// would otherwise just be refused, so move it past the served one.
	if *target != "" && !*keepSerial {
		current, ok, err := fetchCurrentSerial(*target, *zone)
		if err != nil {
			return err
		}
		if ok && !serialNewer(soa.Serial, current) {
			fmt.Printf("Note: %s already serves SOA serial %d, not older than %d from %s -- publishing with serial %d instead (pass -keep-serial to disable).\n",
				*target, current, soa.Serial, *zoneFile, current+1)
			soa.Serial = current + 1
		}
	}

	var previousSOA *dns.SOA
	if *previousSerial != 0 {
		prev := *soa
		prev.Serial = uint32(*previousSerial)
		previousSOA = &prev
	}
	var m *dns.Msg
	switch *denialOfExistence {
	case "nsec3":
		opts := sazu.NSEC3Options{Iterations: uint16(*nsec3Iterations), Salt: *nsec3Salt, OptOut: *nsec3OptOut}
		m, err = sazu.BuildContentPushNSEC3(*zone, soa, rrs, zsk, zskPriv, previousSOA, opts)
	case "nsec":
		m, err = sazu.BuildContentPush(*zone, soa, rrs, zsk, zskPriv, previousSOA)
	}
	if err != nil {
		return err
	}
	// The zone's first content push has no SOA serial to be ordered by,
	// so it must carry the version prerequisite instead; later ones are
	// ordered by their serial and don't need it.
	if *zoneVersion >= 0 {
		m.Answer = append(m.Answer, sazu.BuildVersionPrereq(*zone, uint64(*zoneVersion)))
	} else if *target != "" {
		if _, served, err := fetchCurrentSerial(*target, *zone); err != nil {
			return err
		} else if !served {
			if err := addVersionPrereq(m, *zone, -1, *target, false); err != nil {
				return err
			}
		}
	}
	if err := sendContentPush(*zone, m, zsk, zskPriv, *target); err != nil {
		return err
	}
	if *target != "" {
		noteKeySignatureExpiry(*target, *zone)
	}
	return nil
}

// sendContentPush signs and sends m: as one message if it fits, otherwise
// in segments, which the server puts together and applies at once when it
// has the last one.
func sendContentPush(zone string, m *dns.Msg, zsk *dns.DNSKEY, zskPriv ed25519.PrivateKey, target string) error {
	msgs, err := sazu.SplitContentPush(m)
	if err != nil {
		return err
	}
	for i, msg := range msgs {
		if len(msgs) > 1 {
			fmt.Printf("Segment %d of %d\n", i+1, len(msgs))
		}
		for attempt := 1; ; attempt++ {
			// Signed just before it is sent: a long push can outlast one
			// SIG(0) lifetime.
			inception, expiration := sig0Window()
			wire, err := sazu.SignUpdate(msg, zsk, zskPriv, inception, expiration)
			if err != nil {
				return err
			}
			stored, err := sendSigned(zone, wire, zsk, target, false)
			if errors.Is(err, errRateLimited) && len(msgs) > 1 && attempt < 10 {
				fmt.Printf("Rate limited; continuing in %s.\n", rateLimitWait)
				time.Sleep(rateLimitWait)
				continue
			}
			if err != nil {
				return err
			}
			if stored && i == len(msgs)-1 {
				return fmt.Errorf("the server is still missing segments (it may have restarted meanwhile); run the command again")
			}
			break
		}
	}
	return nil
}

// rateLimitWait is how long a segmented push pauses when the server's
// per-address limit, which counts by the minute, is reached.
var rateLimitWait = 15 * time.Second

// noteKeySignatureExpiry prints a reminder when the KSK's signature over the
// zone's DNSKEY RRset, which content pushes never renew, expires before long.
func noteKeySignatureExpiry(target, zone string) {
	expires, ok := keySignatureExpiry(target, zone)
	if ok && time.Until(expires) < 10*24*time.Hour {
		fmt.Printf("WARNING: the KSK's signature over %s's DNSKEY RRset expires %s. Run 'sazuctl renew-keys' before then, or the zone stops validating.\n",
			zone, expires.UTC().Format(time.RFC3339))
	}
}

// keySignatureExpiry returns when the last RRSIG over the DNSKEY RRset that
// target serves for zone expires.
func keySignatureExpiry(target, zone string) (expires time.Time, ok bool) {
	resp, err := queryTargetDO(target, zone, dns.TypeDNSKEY, true)
	if err != nil {
		return time.Time{}, false
	}
	for _, rr := range resp.Answer {
		if sig, isSig := rr.(*dns.RRSIG); isSig && sig.TypeCovered == dns.TypeDNSKEY {
			if t := time.Unix(int64(sig.Expiration), 0); t.After(expires) {
				expires, ok = t, true
			}
		}
	}
	return expires, ok
}

// runRenewKeys re-signs a zone's DNSKEY RRset, unchanged, with its KSK. Only
// the KSK may sign it, so routine content pushes, which are signed by the
// ZSK, can't keep that signature fresh.
func runRenewKeys(args []string) error {
	fs := flag.NewFlagSet("renew-keys", flag.ExitOnError)
	zone := fs.String("zone", "", "zone whose DNSKEY RRset to sign again")
	kskPath := fs.String("ksk-key", "", "path to the zone's KSK (must already exist)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to")
	validity := fs.Duration("validity", sazu.DefaultSignatureValidity, "how long the new signature is valid; the next renewal has to happen before it ends")
	udp := addUDPFlag(fs)
	passphraseFile := addPassphraseFlag(fs)
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" || *target == "" {
		return fmt.Errorf("-zone, -ksk-key and -target are required (the zone's current DNSKEY set is read from -target)")
	}
	if *validity < time.Hour || *validity > 366*24*time.Hour {
		return fmt.Errorf("-validity must be between 1h and 8784h (a year)")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	kskPriv, err := sazu.LoadPrivateKey(*kskPath, passphrase)
	if err != nil {
		return fmt.Errorf("-ksk-key %s: %w", *kskPath, err)
	}
	ksk := sazu.DNSKEYFor(*zone, kskPriv, true)
	printKeyInfo(*kskPath, ksk)

	current, err := fetchCurrentDNSKEYs(*target, *zone)
	if err != nil {
		return err
	}
	m, err := sazu.BuildRenewKeysPush(*zone, current, ksk, kskPriv, *validity)
	if err != nil {
		return err
	}
	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	fmt.Printf("Signing %s's %d DNSKEY(s) again, valid until %s\n", *zone, len(current), time.Now().Add(*validity).UTC().Format(time.RFC3339))
	return signSelfVerifyAndSend(*zone, wire, ksk, *target, *udp)
}

// runContact registers or clears a zone's §11.4 registration-contact
// address(es) -- the address(es) sazu-watchd (§11.4) alerts on delegation
// changes. A separate subcommand, rather than telling users to fold it
// into a zone file push themselves, specifically so nobody accidentally
// runs the contact TXT through the zone-content signing path (see
// sazu.BuildContactOp's doc comment for why that would silently do the
// wrong thing).
func runContact(args []string) error {
	fs := flag.NewFlagSet("contact", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to register a contact for")
	keyPath := fs.String("key", "", "path to the zone's KSK, as pinned at the server (a ZSK can't change the contact)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	udp := addUDPFlag(fs)
	clear := fs.Bool("clear", false, "clear the zone's registered contact instead of setting one")
	var addresses stringSliceFlag
	fs.Var(&addresses, "address", "contact address: mailto:you@example.org, or https://... for a webhook (repeatable)")
	passphraseFile := addPassphraseFlag(fs)
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *keyPath == "" {
		return fmt.Errorf("-zone and -key are required")
	}
	if *clear == (len(addresses) > 0) {
		return fmt.Errorf("specify exactly one of -clear or one or more -address")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}

	key, priv, generated, err := sazu.LoadOrGenerateKey(*keyPath, *zone, true, passphrase)
	if err != nil {
		return err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "No key found at %s -- generated a new one. This only succeeds if the "+
			"server already pinned this exact key for %s.\n", *keyPath, *zone)
	}
	printKeyInfo(*keyPath, key)

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(*zone), dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate

	if *clear {
		m.Remove([]dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: sazu.ContactOwnerName(*zone), Rrtype: dns.TypeTXT, Class: dns.ClassINET}}})
	} else {
		op, err := sazu.BuildContactOp(*zone, addresses)
		if err != nil {
			return err
		}
		m.Insert([]dns.RR{op})
	}

	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, key, priv, inception, expiration)
	if err != nil {
		return err
	}
	return signSelfVerifyAndSend(*zone, wire, key, *target, *udp)
}

// runCancelRollover cancels a zone's pending KSK rollover -- one sent
// without the current KSK's co-signature, e.g. by someone who took over
// the registrar account. Authenticated by the current KSK.
func runCancelRollover(args []string) error {
	fs := flag.NewFlagSet("cancel-rollover", flag.ExitOnError)
	zone := fs.String("zone", "", "zone whose pending KSK rollover to cancel")
	kskPath := fs.String("ksk-key", "", "path to the zone's current KSK (must already exist)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	passphraseFile := addPassphraseFlag(fs)
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" {
		return fmt.Errorf("-zone and -ksk-key are required")
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	kskPriv, err := sazu.LoadPrivateKey(*kskPath, passphrase)
	if err != nil {
		return fmt.Errorf("-ksk-key %s: %w", *kskPath, err)
	}
	ksk := sazu.DNSKEYFor(*zone, kskPriv, true)
	printKeyInfo(*kskPath, ksk)

	m := sazu.BuildCancelRolloverPush(*zone)
	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	return signSelfVerifyAndSend(*zone, wire, ksk, *target, false)
}

// sameKeyMaterial reports whether a and b are the same DNSKEY.
func sameKeyMaterial(a, b *dns.DNSKEY) bool {
	return a.Flags == b.Flags && a.Protocol == b.Protocol && a.Algorithm == b.Algorithm && a.PublicKey == b.PublicKey
}

// runDecommissionZone requests a zone's complete removal -- see
// sazu.BuildDecommissionPush's own doc comment for exactly what that
// means server-side. Authenticated by the zone's own KSK, which must
// already exist (never generated here -- a freshly generated key could
// never match what the server actually has pinned, guaranteeing this
// fails rather than doing anything).
func runDecommissionZone(args []string) error {
	fs := flag.NewFlagSet("decommission-zone", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to remove entirely")
	kskPath := fs.String("ksk-key", "", "path to the zone's own KSK (must already exist)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	passphraseFile := addPassphraseFlag(fs)
	confirm := fs.Bool("yes", false, "confirm this zone should really be removed entirely (required)")
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" {
		return fmt.Errorf("-zone and -ksk-key are required")
	}
	if !*confirm {
		return fmt.Errorf("this permanently removes %s -- its KSK, every ZSK, all content, and its contact registration -- from the server; re-run with -yes to confirm", *zone)
	}
	passphrase, err := readPassphraseFile(*passphraseFile)
	if err != nil {
		return err
	}
	kskPriv, err := sazu.LoadPrivateKey(*kskPath, passphrase)
	if err != nil {
		return fmt.Errorf("-ksk-key %s: %w (the zone's own KSK must already exist -- this flag never generates one)", *kskPath, err)
	}
	ksk := sazu.DNSKEYFor(*zone, kskPriv, true)
	printKeyInfo(*kskPath, ksk)

	m := sazu.BuildDecommissionPush(*zone)
	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	fmt.Printf("Decommissioning %s, authenticated by KSK key tag %d\n", *zone, ksk.KeyTag())
	return signSelfVerifyAndSend(*zone, wire, ksk, *target, false)
}

// runAddZSK registers a new, optional ZSK for a zone that already has a
// KSK -- the cheap path (see keys.go's KeyRole doc comment,
// plugin/sazu): an ordinary push, authenticated by -ksk-key (the zone's
// KSK: the server refuses any DNSKEY RRset change authenticated or
// signed by anything else), that adds -zsk-key's DNSKEY record. No registrar interaction, no
// chain-of-trust network walk on the server's side.
func runAddZSK(args []string) error {
	fs := flag.NewFlagSet("add-zsk", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to register a new ZSK for")
	kskPath := fs.String("ksk-key", "", "path to the zone's KSK -- the only key the server accepts a DNSKEY RRset change from")
	zskPath := fs.String("zsk-key", "", "path to the ZSK to register (created if missing)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	udp := addUDPFlag(fs)
	kskPassphraseFile := addPassphraseFlag(fs)
	zskPassphraseFile := fs.String("zsk-key-passphrase-file", "", "like -key-passphrase-file, but for -zsk-key")
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" || *zskPath == "" {
		return fmt.Errorf("-zone, -ksk-key, and -zsk-key are required")
	}
	if *target == "" {
		return fmt.Errorf("-target is required: this command needs to query the zone's current DNSKEY set live before it can correctly sign a change to it")
	}
	kskPassphrase, err := readPassphraseFile(*kskPassphraseFile)
	if err != nil {
		return err
	}
	ksk, kskPriv, _, err := sazu.LoadOrGenerateKey(*kskPath, *zone, true, kskPassphrase)
	if err != nil {
		return err
	}
	printKeyInfo(*kskPath, ksk)

	zskPassphrase, err := readPassphraseFile(*zskPassphraseFile)
	if err != nil {
		return err
	}
	zsk, _, generated, err := sazu.LoadOrGenerateKey(*zskPath, *zone, false, zskPassphrase)
	if err != nil {
		return err
	}
	if generated {
		fmt.Fprintf(os.Stderr, "No ZSK found at %s -- generated a new one.\n", *zskPath)
	}
	printKeyInfo(*zskPath, zsk)

	// The DNSKEY RRset's RRSIG must cover its complete membership, not
	// just the record being added -- see BuildAddZSKPush's own doc
	// comment for why -target is required here to fetch that live: this
	// tool tracks no server-side state of its own.
	current, err := fetchCurrentDNSKEYs(*target, *zone)
	if err != nil {
		return err
	}
	m, err := sazu.BuildAddZSKPush(*zone, current, zsk, ksk, kskPriv)
	if err != nil {
		return err
	}

	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	fmt.Printf("Registering ZSK key tag %d for %s, authenticated by key tag %d\n", zsk.KeyTag(), *zone, ksk.KeyTag())
	return signSelfVerifyAndSend(*zone, wire, ksk, *target, *udp)
}

// runRetireZSK removes a previously registered ZSK from a zone -- the
// RFC 2136 §2.5.4 "delete one RR" shape findRetiredZSKKeytag
// (plugin/sazu/handler.go) looks for. -zsk-key must already exist (it is
// never generated here -- retiring a key that was never created makes no
// sense).
func runRetireZSK(args []string) error {
	fs := flag.NewFlagSet("retire-zsk", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to retire a ZSK from")
	kskPath := fs.String("ksk-key", "", "path to the zone's KSK -- the only key the server accepts a DNSKEY RRset change from")
	zskPath := fs.String("zsk-key", "", "path to the ZSK being retired (must already exist)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	udp := addUDPFlag(fs)
	force := fs.Bool("force", false, "retire the ZSK even though it signed the content being served, which stops validating until the next 'sazuctl publish-zone' (for a stolen key)")
	kskPassphraseFile := addPassphraseFlag(fs)
	zskPassphraseFile := fs.String("zsk-key-passphrase-file", "", "like -key-passphrase-file, but for -zsk-key")
	zoneVersion := addZoneVersionFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" || *kskPath == "" || *zskPath == "" {
		return fmt.Errorf("-zone, -ksk-key, and -zsk-key are required")
	}
	if *target == "" {
		return fmt.Errorf("-target is required: this command needs to query the zone's current DNSKEY set live before it can correctly sign a change to it")
	}
	kskPassphrase, err := readPassphraseFile(*kskPassphraseFile)
	if err != nil {
		return err
	}
	ksk, kskPriv, _, err := sazu.LoadOrGenerateKey(*kskPath, *zone, true, kskPassphrase)
	if err != nil {
		return err
	}
	printKeyInfo(*kskPath, ksk)

	zsk, _, err := loadOptionalZSK(*zskPath, *zskPassphraseFile, *zone)
	if err != nil {
		return err
	}
	printKeyInfo(*zskPath, zsk)

	if !*force {
		inUse, err := signsServedContent(*target, *zone, zsk)
		if err != nil {
			return err
		}
		if inUse {
			return fmt.Errorf("the content %s serves for %s is signed by this ZSK (key tag %d) and would stop validating: "+
				"run 'sazuctl publish-zone' with another registered ZSK first, or pass -force if this key is compromised", *target, *zone, zsk.KeyTag())
		}
	}

	// See runAddZSK's identical comment: the DNSKEY RRset's RRSIG must
	// cover its complete remaining membership after this key is gone,
	// not just the deletion itself, which is why this needs a live
	// -target too.
	current, err := fetchCurrentDNSKEYs(*target, *zone)
	if err != nil {
		return err
	}
	m, err := sazu.BuildRetireZSKPush(*zone, current, zsk, ksk, kskPriv)
	if err != nil {
		return err
	}

	if err := addVersionPrereq(m, *zone, *zoneVersion, *target, false); err != nil {
		return err
	}
	inception, expiration := sig0Window()
	wire, err := sazu.SignUpdate(m, ksk, kskPriv, inception, expiration)
	if err != nil {
		return err
	}
	fmt.Printf("Retiring ZSK key tag %d for %s, authenticated by key tag %d\n", zsk.KeyTag(), *zone, ksk.KeyTag())
	return signSelfVerifyAndSend(*zone, wire, ksk, *target, *udp)
}

// signsServedContent reports whether zsk made the signature over the SOA
// that target serves for zone.
func signsServedContent(target, zone string, zsk *dns.DNSKEY) (bool, error) {
	resp, err := queryTargetDO(target, zone, dns.TypeSOA, true)
	if err != nil {
		return false, fmt.Errorf("querying %s for %s's current SOA: %w", target, zone, err)
	}
	for _, rr := range resp.Answer {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.KeyTag == zsk.KeyTag() && sig.Algorithm == zsk.Algorithm {
			return true, nil
		}
	}
	return false, nil
}

// rotateKeyChoiceData is rotate-key-choice.txt's template data.
type rotateKeyChoiceData struct {
	Zone      string
	HasZSK    bool
	ZSKKeyTag uint16
}

// runRotateKey is the decision-support entry point a customer reaches
// for whenever they want to rotate *some* key and isn't sure which kind
// -- the ZSK/KSK tradeoff this whole feature is about. Run with no -role
// at all, it makes no change and instead prints rotate-key-choice.txt
// explaining the tradeoff and asking the user to choose explicitly; it
// only ever acts once -role is given.
func runRotateKey(args []string) error {
	fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
	zone := fs.String("zone", "", "zone to rotate a key for")
	role := fs.String("role", "", `which key to rotate: "ksk" or "zsk" (omit to see the tradeoff explained first)`)
	keyPath := fs.String("key", "", "path to the current KSK")
	newKeyPath := fs.String("new-key", "", "(-role ksk) path to the new KSK (created if missing)")
	currentZSKPath := fs.String("current-zsk-key", "", "(-role zsk) path to the ZSK being replaced")
	newZSKPath := fs.String("new-zsk-key", "", "(-role zsk) path to the new ZSK (created if missing)")
	target := fs.String("target", "", "host:port, or an https:// URL for DNS over HTTPS, to send the signed push to (omit to just self-verify)")
	udp := fs.Bool("udp", false,
		"(-role zsk only -- never honored for -role ksk, a KSK rollover, which a compliant server always refuses "+
			"over UDP) attempt UDP instead of the default TCP; see add-zsk/retire-zsk's own -udp for the full reasoning")
	passphraseFile := addPassphraseFlag(fs)
	newPassphraseFile := fs.String("new-key-passphrase-file", "", "like -key-passphrase-file, but for the new key/ZSK")
	lostOldKey := fs.Bool("lost-old-key", false,
		"(-role ksk) the current KSK is lost: send the rollover without its co-signature. The server then holds it for "+
			"its hold-down (default 72h) and alerts the zone's contact; re-run the same command after that to complete it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *zone == "" {
		return fmt.Errorf("-zone is required")
	}

	if *role == "" {
		data := rotateKeyChoiceData{Zone: dns.Fqdn(*zone)}
		if *currentZSKPath != "" {
			if priv, err := sazu.LoadPrivateKey(*currentZSKPath, nil); err == nil {
				data.HasZSK = true
				data.ZSKKeyTag = sazu.DNSKEYFor(*zone, priv, false).KeyTag()
			}
		}
		printGuidance("rotate-key-choice.txt", data)
		return fmt.Errorf("no -role given -- see the explanation above, then re-run with -role ksk or -role zsk")
	}

	switch *role {
	case "zsk":
		if *keyPath == "" || *currentZSKPath == "" || *newZSKPath == "" {
			return fmt.Errorf("-role zsk needs -key (the KSK, or any authorized key), -current-zsk-key, and -new-zsk-key")
		}
		// The pre-publish method (RFC 6781 §4.1.1.1): the old ZSK can only
		// go once nothing served is signed by it, so this takes two runs
		// with a publish-zone in between.
		registered, err := zskIsRegistered(*newZSKPath, *newPassphraseFile, *target, *zone)
		if err != nil {
			return err
		}
		if !registered {
			if err := runAddZSK([]string{
				"-zone", *zone, "-ksk-key", *keyPath, "-key-passphrase-file", *passphraseFile,
				"-zsk-key", *newZSKPath, "-zsk-key-passphrase-file", *newPassphraseFile,
				"-target", *target, udpFlagArg(*udp),
			}); err != nil {
				return fmt.Errorf("registering the new ZSK: %w", err)
			}
			fmt.Println()
			fmt.Println("The new ZSK is registered; the old one still is, too. To finish the rotation:")
			fmt.Println("  1. wait an hour (the DNSKEY RRset's TTL), so that resolvers know the new key")
			fmt.Printf("  2. sazuctl publish-zone -zone %s -zsk-key %s ...\n", *zone, *newZSKPath)
			fmt.Println("  3. wait until the old signatures have left caches (the longest TTL in your zone)")
			fmt.Println("  4. run this same command again: it then retires the old ZSK")
			return nil
		}
		fmt.Println("The new ZSK is already registered. Retiring the old one:")
		fmt.Println()
		// Note: the old ZSK's own passphrase, if it has one, isn't
		// forwarded here -- rotate-key -role zsk only accepts one
		// passphrase flag pair (for the KSK and the new ZSK). Retire an
		// encrypted old ZSK directly with 'sazuctl retire-zsk
		// -zsk-key-passphrase-file' instead if that combination applies.
		if err := runRetireZSK([]string{
			"-zone", *zone, "-ksk-key", *keyPath, "-key-passphrase-file", *passphraseFile,
			"-zsk-key", *currentZSKPath,
			"-target", *target, udpFlagArg(*udp),
		}); err != nil {
			return fmt.Errorf("retiring the old ZSK (the new one is registered and usable): %w", err)
		}
		return nil
	case "ksk":
		if *newKeyPath == "" || (*keyPath == "" && !*lostOldKey) {
			return fmt.Errorf("-role ksk needs -new-key, and -key (the current KSK) unless -lost-old-key")
		}
		if *target == "" {
			return fmt.Errorf("-target is required: a KSK rollover needs to query the zone's current DNSKEY set live before it can correctly sign the complete resulting set")
		}
		fmt.Println("KSK rotation requires a new DS record at your registrar, exactly like first onboarding this")
		fmt.Println("zone did -- if the push below is refused with a DS-related diagnostic, follow the guidance")
		fmt.Println("it prints (the new key's DS record, and how to publish it) before trying again.")
		fmt.Println()
		var oldKSK *dns.DNSKEY
		var oldPriv ed25519.PrivateKey
		if !*lostOldKey {
			passphrase, err := readPassphraseFile(*passphraseFile)
			if err != nil {
				return err
			}
			if oldPriv, err = sazu.LoadPrivateKey(*keyPath, passphrase); err != nil {
				return fmt.Errorf("-key %s: %w", *keyPath, err)
			}
			oldKSK = sazu.DNSKEYFor(*zone, oldPriv, true)
			printKeyInfo(*keyPath, oldKSK)
		}

		newPassphrase, err := readPassphraseFile(*newPassphraseFile)
		if err != nil {
			return err
		}
		newKSK, newPriv, generated, err := sazu.LoadOrGenerateKey(*newKeyPath, *zone, true, newPassphrase)
		if err != nil {
			return err
		}
		if generated {
			fmt.Fprintf(os.Stderr, "No key found at %s -- generated a new one.\n", *newKeyPath)
		}
		printKeyInfo(*newKeyPath, newKSK)

		// The resulting DNSKEY RRset's RRSIG must cover the new KSK plus
		// every currently registered ZSK, not just the new KSK alone --
		// see BuildKSKRolloverPush's own doc comment for why -target is
		// required here to fetch that live: this tool tracks no
		// server-side state of its own.
		current, err := fetchCurrentDNSKEYs(*target, *zone)
		if err != nil {
			return err
		}
		var m *dns.Msg
		if *lostOldKey {
			// Without the old key, the one to remove is whichever
			// SEP-flagged key the zone serves today.
			for _, k := range current {
				if k.Flags&dns.SEP != 0 && !sameKeyMaterial(k, newKSK) {
					oldKSK = k
				}
			}
			if oldKSK == nil {
				return fmt.Errorf("%s serves no KSK for %s to replace", *target, *zone)
			}
			fmt.Println("Sending the rollover WITHOUT the current KSK's co-signature: the server holds it for its")
			fmt.Println("hold-down and alerts the zone's contact. Re-run this same command once it has passed.")
			m, err = sazu.BuildKSKRolloverPush(*zone, current, oldKSK, newKSK, newPriv)
		} else {
			// Co-signed by the current KSK, so the server applies it
			// right away instead of holding it for its hold-down.
			m, err = sazu.BuildKSKRolloverPushCoSigned(*zone, current, oldKSK, oldPriv, newKSK, newPriv)
		}
		if err != nil {
			return err
		}

		if err := addVersionPrereq(m, *zone, -1, *target, false); err != nil {
			return err
		}
		inception, expiration := sig0Window()
		wire, err := sazu.SignUpdate(m, newKSK, newPriv, inception, expiration)
		if err != nil {
			return err
		}
		return signSelfVerifyAndSend(*zone, wire, newKSK, *target, false)
	default:
		return fmt.Errorf(`-role must be "ksk" or "zsk", got %q`, *role)
	}
}

// zskIsRegistered reports whether target serves the key at path, which need
// not exist, as a DNSKEY of zone.
func zskIsRegistered(path, passphraseFile, target, zone string) (bool, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return false, nil
	}
	zsk, _, err := loadOptionalZSK(path, passphraseFile, zone)
	if err != nil {
		return false, err
	}
	current, err := fetchCurrentDNSKEYs(target, zone)
	if err != nil {
		return false, err
	}
	for _, k := range current {
		if sameKeyMaterial(k, zsk) {
			return true, nil
		}
	}
	return false, nil
}

// udpFlagArg renders -udp as a flag argument, so rotate-key -role zsk can
// forward its own -udp choice into the add-zsk/retire-zsk calls it
// makes internally.
func udpFlagArg(udp bool) string {
	if udp {
		return "-udp"
	}
	return "-udp=false"
}

// fetchCurrentDNSKEYs queries target live for zone's current, complete
// DNSKEY RRset -- an ordinary, unauthenticated query (over the same
// carrier a push to target would use: TCP for a "host:port" target, or
// DNS over HTTPS for an "https://" URL). Required
// before add-zsk, retire-zsk, or a KSK rollover can correctly sign a
// change to that RRset: an RRSIG covers a whole RRset, never a record
// added or removed independently of the rest, and this tool has no
// other way to know what that RRset currently is -- it tracks no
// server-side state of its own, and sazu's own server never holds a
// private key to recompute a signature on its own behalf either. See
// BuildAddZSKPush/BuildRetireZSKPush/BuildKSKRolloverPush's own doc
// comments in the sazu package for the full reasoning.
func fetchCurrentDNSKEYs(target, zone string) ([]*dns.DNSKEY, error) {
	if target == "" {
		return nil, fmt.Errorf("-target is required: this command needs to query the zone's current DNSKEY set live before it can correctly sign a change to it")
	}
	resp, err := queryTarget(target, zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, fmt.Errorf("querying %s for %s's current DNSKEY set: %w", target, zone, err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("querying %s for %s's current DNSKEY set: %s", target, zone, dns.RcodeToString[resp.Rcode])
	}
	var keys []*dns.DNSKEY
	for _, rr := range resp.Answer {
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s currently serves no DNSKEY records for %s -- is it actually onboarded yet ('sazuctl publish-trust')?", target, zone)
	}
	return keys, nil
}

// fetchCurrentSerial asks target which SOA serial it currently serves for
// zone. ok is false when it serves none -- a zone with no content pushed
// yet, or one not onboarded at all.
func fetchCurrentSerial(target, zone string) (serial uint32, ok bool, err error) {
	resp, err := queryTarget(target, zone, dns.TypeSOA)
	if err != nil {
		return 0, false, fmt.Errorf("querying %s for %s's current SOA: %w", target, zone, err)
	}
	for _, rr := range resp.Answer {
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			return soa.Serial, true, nil
		}
	}
	return 0, false, nil
}

// queryTarget sends one ordinary query for zone/qtype to target -- over
// TCP for a host:port, or as a DNS over HTTPS POST for an https:// URL.
func queryTarget(target, zone string, qtype uint16) (*dns.Msg, error) {
	return queryTargetDO(target, zone, qtype, false)
}

// queryTargetDO is queryTarget, asking for RRSIGs too if do is set.
func queryTargetDO(target, zone string, qtype uint16, do bool) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(zone), qtype)
	if do {
		q.SetEdns0(dns.MaxMsgSize, true)
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}

	var buf []byte
	if strings.HasPrefix(target, "http://") {
		return nil, fmt.Errorf("-target %s: DNS over HTTPS requires an https:// URL (RFC 8484 §5)", target)
	}
	if strings.HasPrefix(target, "https://") {
		url := strings.TrimRight(target, "/") + doh.Path
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", doh.MimeType)
		resp, err := httpsClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		buf, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("reading response: %w", err)
		}
	} else {
		conn, err := net.Dial("tcp", target)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return nil, err
		}
		if err := writeRequest(conn, "tcp", wire); err != nil {
			return nil, fmt.Errorf("sending query: %w", err)
		}
		buf, err = readResponse(conn, "tcp")
		if err != nil {
			return nil, fmt.Errorf("reading response: %w", err)
		}
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(buf); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}
	return resp, nil
}

// serialNewer reports whether a is newer than b under RFC 1982 serial
// arithmetic, the comparison the server applies to SOA serials.
func serialNewer(a, b uint32) bool {
	return a != b && a-b < 1<<31
}

// addZoneVersionFlag registers -zone-version: the zone's current version
// (see plugin/sazu/version.go), for signing a control change without
// asking -target for it -- e.g. on an offline KSK host. -1 means unset.
func addZoneVersionFlag(fs *flag.FlagSet) *int64 {
	return fs.Int64("zone-version", -1,
		"the zone's current version, as published in TXT _sazu-version.<zone> (read from -target if omitted; "+
			"needed to sign a control change offline)")
}

// addVersionPrereq adds the zone's version prerequisite to m, which every
// control change needs: flagVersion if set, otherwise the version read
// from target. With neither, a brand-new zone (neverOnboarded) is at
// version 0; anything else is an error, since signing for a guessed
// version would only get refused.
func addVersionPrereq(m *dns.Msg, zone string, flagVersion int64, target string, neverOnboarded bool) error {
	var v uint64
	switch {
	case flagVersion >= 0:
		v = uint64(flagVersion)
	case target != "":
		fetched, err := fetchZoneVersion(target, zone)
		if err != nil {
			return err
		}
		v = fetched
	case neverOnboarded:
		v = 0
	default:
		return fmt.Errorf("this change needs the zone's current version: pass -target, or -zone-version N "+
			"(read it with: dig TXT %s)", sazu.VersionOwnerName(zone))
	}
	m.Answer = append(m.Answer, sazu.BuildVersionPrereq(zone, v))
	return nil
}

// fetchZoneVersion reads zone's current version from target.
func fetchZoneVersion(target, zone string) (uint64, error) {
	resp, err := queryTarget(target, sazu.VersionOwnerName(zone), dns.TypeTXT)
	if err != nil {
		return 0, fmt.Errorf("querying %s for %s's version: %w", target, zone, err)
	}
	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok && len(txt.Txt) == 1 {
			v, err := strconv.ParseUint(txt.Txt[0], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("%s published an invalid version for %s: %q", target, zone, txt.Txt[0])
			}
			return v, nil
		}
	}
	return 0, fmt.Errorf("%s published no version for %s (is it in the server's scope?)", target, zone)
}

// sig0Window returns the SIG(0) inception and expiration for the next
// message this process signs: inception backdated a minute for clock
// skew, expiration an hour out, inside the server's default maximum
// SIG(0) lifetime. No waiting is needed between signatures: the server
// accepts several different messages from one key within the same
// second, and only refuses a message it has already accepted or one
// older than the newest it has seen.
func sig0Window() (inception, expiration time.Time) {
	now := time.Now()
	return now.Add(-time.Minute), now.Add(time.Hour)
}

// chooseNetwork is signSelfVerifyAndSend's transport decision, pulled
// out as a pure function so it's directly unit-testable without a real
// socket: "tcp" unconditionally unless allowUDP is true and wireLen
// still fits in one safe UDP datagram, in which case "udp". When
// allowUDP is true but wireLen doesn't fit, it falls back to "tcp" and
// returns a non-empty warning explaining why, rather than sending a
// datagram guaranteed to be truncated or dropped.
func chooseNetwork(wireLen int, allowUDP bool) (network, warning string) {
	if allowUDP && wireLen <= safeUDPPushSize {
		return "udp", ""
	}
	if allowUDP {
		return "tcp", fmt.Sprintf("Warning: this push is %d bytes, exceeding the %d-byte safe single-UDP-datagram size -- "+
			"sending over TCP instead of the requested -udp (a truncated UDP response or a bare FORMERR would "+
			"otherwise be the only outcome; there is no safe way to split one UPDATE across several datagrams).",
			wireLen, safeUDPPushSize)
	}
	return "tcp", ""
}

// signSelfVerifyAndSend checks a signed push verifies against its own
// key, then sends it to target -- over TCP (or, opted into, UDP) for a
// "host:port" target, or as a DNS over HTTPS (RFC 8484) POST for an
// "https://" URL -- and reports what the server did with it, or prints
// the wire bytes if no target was given.
//
// TCP is the default for a "host:port" target: it has no size ceiling,
// no IP fragmentation of the signed content, and satisfies the server's
// connection-oriented-transport requirement for onboarding and KSK
// rollover. allowUDP sends over UDP instead when the message fits in one
// safe datagram (never for onboarding or a KSK rollover, which the
// server refuses over UDP), and otherwise warns and uses TCP.
func signSelfVerifyAndSend(zone string, wire []byte, key *dns.DNSKEY, target string, allowUDP bool) error {
	_, err := sendSigned(zone, wire, key, target, allowUDP)
	return err
}

// replyTimeout is how long to wait for the server's verdict. At onboarding
// and KSK rollover the server first walks the chain of trust from the root.
const replyTimeout = 45 * time.Second

// errRateLimited: the server refused the message for the sender's rate.
var errRateLimited = errors.New("too many updates from this address in the last minute")

// sendSigned is signSelfVerifyAndSend that also reports whether the server
// stored the message as a segment of a push it doesn't have complete yet.
func sendSigned(zone string, wire []byte, key *dns.DNSKEY, target string, allowUDP bool) (stored bool, err error) {
	if strings.HasPrefix(target, "http://") {
		return false, fmt.Errorf("-target %s: DNS over HTTPS requires an https:// URL (RFC 8484 §5)", target)
	}
	if err := sazu.VerifySIG0(wire, key); err != nil {
		return false, fmt.Errorf("self-verification failed (this would be a bug): %w", err)
	}
	fmt.Printf("Self-verification: OK (%d bytes)\n", len(wire))

	if target == "" {
		fmt.Printf("No -target given; wire bytes (hex):\n%x\n", wire)
		return false, nil
	}

	if strings.HasPrefix(target, "https://") {
		return sendOverHTTP(zone, wire, key, target)
	}

	network, warning := chooseNetwork(len(wire), allowUDP)
	if warning != "" {
		fmt.Println(warning)
	}

	conn, err := net.DialTimeout(network, target, 5*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(replyTimeout)); err != nil {
		return false, err
	}
	if err := writeRequest(conn, network, wire); err != nil {
		return false, err
	}
	if network == "udp" {
		fmt.Printf("Sent %d bytes to %s over UDP (-udp given)\n", len(wire), target)
	} else {
		fmt.Printf("Sent %d bytes to %s over TCP\n", len(wire), target)
	}

	buf, err := readResponse(conn, network)
	if err != nil {
		return false, fmt.Errorf("no response from %s, so it is unknown whether the push was applied: %w", target, err)
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(buf); err != nil {
		return false, fmt.Errorf("the response (%d bytes) is not a DNS message: %w", len(buf), err)
	}
	return interpretResponse(zone, key, resp)
}

// httpsClient carries DNS over HTTPS requests.
var httpsClient = &http.Client{Timeout: replyTimeout}

// sendOverHTTP sends wire to target (an "https://" URL, with the RFC
// 8484 path appended) as a DNS over HTTPS POST: the exact wire bytes
// SIG(0) was computed over, Content-Type application/dns-message.
func sendOverHTTP(zone string, wire []byte, key *dns.DNSKEY, target string) (stored bool, err error) {
	url := strings.TrimRight(target, "/") + doh.Path
	body := bytes.NewReader(wire)
	contentType := doh.MimeType
	carrier := "application/dns-message"

	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := httpsClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("no response from %s, so it is unknown whether the push was applied: %w", target, err)
	}
	defer resp.Body.Close()
	fmt.Printf("Sent %d bytes to %s as %s (HTTP status %d)\n", len(wire), url, carrier, resp.StatusCode)

	buf, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("reading response body: %w", err)
	}
	respMsg := new(dns.Msg)
	if err := respMsg.Unpack(buf); err != nil {
		return false, fmt.Errorf("the response (HTTP status %d, %d bytes) is not a DNS message: %w", resp.StatusCode, len(buf), err)
	}
	return interpretResponse(zone, key, respMsg)
}

// writeRequest sends wire to conn, prefixing it with the 2-byte
// big-endian length RFC 1035 §4.2.2 requires for TCP framing (not needed
// for UDP, which is message-oriented already).
func writeRequest(conn net.Conn, network string, wire []byte) error {
	if network == "tcp" {
		var lenPrefix [2]byte
		if len(wire) > math.MaxUint16 {
			return fmt.Errorf("request of %d bytes exceeds the 65535-byte TCP message limit", len(wire))
		}
		binary.BigEndian.PutUint16(lenPrefix[:], uint16(len(wire))) //nolint:gosec // G115: length checked just above
		if _, err := conn.Write(lenPrefix[:]); err != nil {
			return err
		}
	}
	_, err := conn.Write(wire)
	return err
}

// readResponse reads one complete response message from conn, handling
// TCP's length-prefix framing.
func readResponse(conn net.Conn, network string) ([]byte, error) {
	if network == "tcp" {
		var lenPrefix [2]byte
		if _, err := io.ReadFull(conn, lenPrefix[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(lenPrefix[:]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// interpretResponse prints a plain-language verdict for the server's
// response to a push, and returns a non-nil error (so sazuctl exits
// non-zero) when the push wasn't accepted. The one case with dedicated
// guidance is ERR_NO_DS_PUBLISHED (§10, reported in the Extended DNS
// Error) -- by far the
// most common reason a first-contact push gets refused, and the one with
// a concrete, actionable next step.
func interpretResponse(zone string, key *dns.DNSKEY, resp *dns.Msg) (stored bool, err error) {
	status, _ := diagnosticStatus(resp)
	if resp.Rcode == dns.RcodeSuccess {
		if status == sazu.StatusSegmentStored {
			fmt.Printf("Segment stored (the server has %s).\n", diagnosticDetail(resp))
			return true, nil
		}
		fmt.Println("Accepted (NOERROR).")
		return false, nil
	}

	switch status {
	case statusErrNoDSPublished:
		printNoDSGuidance(zone, key)
		return false, fmt.Errorf("denied: no DS record published for %s yet", zone)
	case statusErrUnknownSigner:
		printUnknownSignerGuidance(zone, key)
		return false, fmt.Errorf("denied: a DS record for %s is already published, but not for this key", zone)
	case "ERR_STALE_VERSION":
		return false, fmt.Errorf("denied: %s's version changed since this was signed (another control change was applied "+
			"first, or this is a replay) -- re-run the command so it reads the current version", zone)
	case "ERR_ROLLOVER_PENDING":
		return false, fmt.Errorf("rollover recorded as pending: it was not co-signed by the current KSK, so the server holds it "+
			"for its hold-down and alerts the zone's contact (%s) -- re-run the same command then to complete it",
			diagnosticDetail(resp))
	case "ERR_RATE_LIMITED":
		return false, fmt.Errorf("denied: %w", errRateLimited)
	case "ERR_VERSION_REQUIRED":
		return false, fmt.Errorf("denied: this change must carry %s's current version -- pass -target or -zone-version", zone)
	}

	rcodeName := dns.RcodeToString[resp.Rcode]
	if status != "" {
		if detail := diagnosticDetail(resp); detail != "" {
			status += ": " + detail
		}
		return false, fmt.Errorf("denied: %s (%s)", rcodeName, status)
	}
	return false, fmt.Errorf("denied: %s", rcodeName)
}

// statusErrNoDSPublished mirrors the constant of the same name in
// plugin/sazu/handler.go -- kept as a literal here rather than imported
// since it's an unexported implementation detail of the server, not part
// of that package's public API; the wire value is what actually matters,
// and it's fixed by the design doc's §10 status-code list.
const statusErrNoDSPublished = "ERR_NO_DS_PUBLISHED"

// statusErrUnknownSigner mirrors the constant of the same name in
// plugin/sazu/handler.go, for the same reason statusErrNoDSPublished does.
const statusErrUnknownSigner = "ERR_UNKNOWN_SIGNER"

// diagnosticDetail returns the detail of the status a server reported in
// its Extended DNS Error, or "".
func diagnosticDetail(m *dns.Msg) string {
	_, detail, _ := sazu.ResponseStatus(m)
	return detail
}

// diagnosticStatus returns the SAZU status code a server reported in its
// Extended DNS Error, if any.
func diagnosticStatus(m *dns.Msg) (string, bool) {
	status, _, ok := sazu.ResponseStatus(m)
	return status, ok
}

func printNoDSGuidance(zone string, key *dns.DNSKEY) {
	printGuidance("no-ds.txt", dsGuidanceDataFor(zone, key))
}

// printUnknownSignerGuidance explains ERR_UNKNOWN_SIGNER: a DS record
// already exists for zone, just not for this key. Deliberately does not
// assume anything adversarial -- the far more likely explanation is that
// the zone's current host already has its own DNSSEC set up (its own
// key, unrelated to SAZU), which is exactly the state the no-DS guidance
// above recommends putting a domain into during migration. chain.go's
// VerifyChainOfTrust accepts a candidate key as soon as *any* published DS
// matches it, so a second, coexisting DS record for this key is enough --
// nothing needs to be removed first.
func printUnknownSignerGuidance(zone string, key *dns.DNSKEY) {
	printGuidance("unknown-signer.txt", dsGuidanceDataFor(zone, key))
}

func printKeyInfo(path string, key *dns.DNSKEY) {
	fmt.Printf("Ed25519 key -> %s\n", path)
	fmt.Printf("  key type:  %d (%s)\n", key.Flags, keyTypeLabel(key.Flags))
	fmt.Printf("  algorithm: %d (%s)\n", key.Algorithm, algorithmLabel(key.Algorithm))
	fmt.Printf("  key tag:   %d\n", key.KeyTag())
	fmt.Printf("  public key (base64): %s\n", key.PublicKey)
}

// keyTypeLabel names the DNSKEY flags value the way registrar UIs
// commonly present it (e.g. AWS Route 53's "public key type" field):
// 256 for a Zone Signing Key (the ZONE bit only) or 257 for a Key Signing
// Key (ZONE + SEP). SAZU always generates SEP-flagged (KSK) keys, so 257
// is what you'll see today, but this stays correct if that ever changes.
func keyTypeLabel(flags uint16) string {
	switch flags {
	case dns.ZONE | dns.SEP:
		return "KSK"
	case dns.ZONE:
		return "ZSK"
	default:
		return "unrecognized flags"
	}
}

func algorithmLabel(algorithm uint8) string {
	if name, ok := dns.AlgorithmToString[algorithm]; ok {
		return name
	}
	return "unknown"
}
