package sazu

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Segmented content pushes (§5.4). A DNS message holds at most 65535 bytes,
// which a signed zone of a few hundred names exceeds. A larger push is sent
// as several UPDATEs, each SIG(0)-signed by the same registered key and each
// carrying a TXT directive at "_sazu-segment.<zone>" that names the push,
// its SOA serial, and the segment's place in it. The server keeps the
// segments until it has them all, then processes their records together as
// one content push. Until then nothing it serves changes.

const segmentOwnerPrefix = "_sazu-segment."

const (
	// DefaultMaxZoneSize bounds the messages of one segmented push, added
	// up. setup.go applies it unless max_zone_size says otherwise.
	DefaultMaxZoneSize = 8 << 20
	// stagedPushes is how many pushes of the maximum size may be staged at
	// once, over all zones.
	stagedPushes = 16
	// segmentTimeout is how long a push may take from its first segment.
	segmentTimeout = 15 * time.Minute
	// segmentSize is what SplitContentPush fills a segment up to, leaving
	// room for the directive, prerequisites, OPT and SIG(0).
	segmentSize = 60000
)

// segmentInfo is a segment directive: the TXT strings id, serial, index
// (from 1) and total.
type segmentInfo struct {
	id           string
	serial       uint32
	index, total int
}

func parseSegmentInfo(txt []string) (*segmentInfo, error) {
	if len(txt) != 4 || len(txt[0]) == 0 || len(txt[0]) > 64 {
		return nil, fmt.Errorf("malformed segment directive")
	}
	serial, err1 := strconv.ParseUint(txt[1], 10, 32)
	index, err2 := strconv.ParseUint(txt[2], 10, 16)
	total, err3 := strconv.ParseUint(txt[3], 10, 16)
	if err1 != nil || err2 != nil || err3 != nil || index < 1 || index > total {
		return nil, fmt.Errorf("malformed segment directive")
	}
	return &segmentInfo{id: txt[0], serial: uint32(serial), index: int(index), total: int(total)}, nil
}

type stagedPush struct {
	segmentInfo // of its first segment to arrive; index is meaningless
	keyTag      uint16
	started     time.Time
	size        int
	segments    map[int]stagedSegment
}

type stagedSegment struct {
	ops, prereqs []dns.RR
	size         int
}

type assembledPush struct{ ops, prereqs []dns.RR }

// SegmentStore holds incomplete segmented pushes, at most one per zone, in
// memory: a restart loses them and the client starts over. A nil
// *SegmentStore refuses every segment.
type SegmentStore struct {
	maxPush int

	mu     sync.Mutex
	pushes map[string]*stagedPush
	size   int
	now    func() time.Time // overridable in tests
}

// NewSegmentStore returns a SegmentStore accepting pushes of up to maxPush
// bytes.
func NewSegmentStore(maxPush int) *SegmentStore {
	return &SegmentStore{maxPush: maxPush, pushes: make(map[string]*stagedPush), now: time.Now}
}

// Add stores one segment of a push for zone, signed by the key with tag
// keyTag. It returns the whole push once complete, and otherwise the verdict
// to answer with.
func (s *SegmentStore) Add(zone string, keyTag uint16, info segmentInfo, ops, prereqs []dns.RR, size int) (*assembledPush, *verdict) {
	if s == nil {
		return nil, refuse(statusErrZoneTooLarge)
	}
	zone = normalizeZone(zone)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for z, p := range s.pushes {
		if now.Sub(p.started) > segmentTimeout {
			s.dropLocked(z)
		}
	}

	p := s.pushes[zone]
	if p != nil && (p.id != info.id || p.serial != info.serial || p.total != info.total || p.keyTag != keyTag) {
		// Another push. An older one, such as a replayed segment, must
		// not displace a newer one that is still arriving.
		if p.serial != info.serial && !serialGreater(info.serial, p.serial) {
			return nil, refuse(statusErrStaleSerial)
		}
		s.dropLocked(zone)
		p = nil
	}
	if p == nil {
		p = &stagedPush{segmentInfo: info, keyTag: keyTag, started: now, segments: make(map[int]stagedSegment)}
	}
	old := p.segments[info.index].size // 0 unless the segment is sent again
	if p.size-old+size > s.maxPush || s.size-old+size > s.maxPush*stagedPushes {
		return nil, &verdict{dns.RcodeRefused, statusErrZoneTooLarge, fmt.Sprintf("limit is %d bytes", s.maxPush)}
	}
	p.segments[info.index] = stagedSegment{ops: ops, prereqs: prereqs, size: size}
	p.size += size - old
	s.size += size - old
	s.pushes[zone] = p
	if len(p.segments) < p.total {
		return nil, &verdict{dns.RcodeSuccess, StatusSegmentStored, fmt.Sprintf("%d of %d", len(p.segments), p.total)}
	}

	out := &assembledPush{}
	for i := 1; i <= p.total; i++ {
		out.ops = append(out.ops, p.segments[i].ops...)
		out.prereqs = append(out.prereqs, p.segments[i].prereqs...)
	}
	s.dropLocked(zone)
	return out, nil
}

// Drop forgets zone's staged push, if any. Every applied update does this:
// what the segments were made for has changed.
func (s *SegmentStore) Drop(zone string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked(normalizeZone(zone))
}

func (s *SegmentStore) dropLocked(zone string) {
	if p, ok := s.pushes[zone]; ok {
		s.size -= p.size
		delete(s.pushes, zone)
	}
}

// SplitContentPush returns m, a content push, as the messages to send it in:
// m itself if it fits one, otherwise segments of it. Each gets m's
// prerequisites. They still need signing.
func SplitContentPush(m *dns.Msg) ([]*dns.Msg, error) {
	soa := apexSOAByClass(m.Ns, m.Question[0].Name)
	if soa == nil {
		return nil, fmt.Errorf("sazu: not a content push: no apex SOA")
	}
	var parts [][]dns.RR
	size := segmentSize
	for _, rr := range m.Ns {
		n := dns.Len(rr)
		if n > segmentSize {
			return nil, fmt.Errorf("sazu: one %s record at %s is too large for a DNS message", dns.TypeToString[rr.Header().Rrtype], rr.Header().Name)
		}
		if size+n > segmentSize {
			parts, size = append(parts, nil), 0
		}
		parts[len(parts)-1] = append(parts[len(parts)-1], rr)
		size += n
	}
	if len(parts) == 1 {
		return []*dns.Msg{m}, nil
	}

	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	msgs := make([]*dns.Msg, len(parts))
	for i, part := range parts {
		msg := new(dns.Msg)
		msg.SetUpdate(m.Question[0].Name)
		msg.Answer = slices.Clone(m.Answer)
		msg.Ns = append([]dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: segmentOwnerPrefix + normalizeZone(m.Question[0].Name), Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: []string{hex.EncodeToString(id[:]), strconv.FormatUint(uint64(soa.Serial), 10), strconv.Itoa(i + 1), strconv.Itoa(len(parts))},
		}}, part...)
		msgs[i] = msg
	}
	return msgs, nil
}

// apexSOAByClass is apexSOA for records built in Go, whose Rdlength isn't set.
func apexSOAByClass(ops []dns.RR, zone string) *dns.SOA {
	for _, rr := range ops {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Class == dns.ClassINET && strings.EqualFold(soa.Hdr.Name, dns.Fqdn(zone)) {
			return soa
		}
	}
	return nil
}
