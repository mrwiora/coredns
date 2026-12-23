package dnsserver

import (
	"net"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func newTestRawCapture(capacity int) *rawCapture {
	c := newRawCapture(map[int]struct{}{dns.OpcodeUpdate: {}})
	c.capacity = capacity
	return c
}

// rawUpdate returns the header of an UPDATE request with the given ID.
func rawUpdate(hi, lo byte) []byte {
	m := make([]byte, 12)
	m[0], m[1], m[2] = hi, lo, dns.OpcodeUpdate<<3
	return m
}

// Every request's entry is claimed right after Put, so the table never
// fills; the eviction queue must stay bounded anyway (Strix vuln-0001:
// one UPDATE packet each, from anyone, grew it without end).
func TestRawCaptureOrderBoundedWhenClaimed(t *testing.T) {
	c := newTestRawCapture(16)
	for i := range 100000 {
		addr := &net.UDPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)), Port: 53}
		c.put(addr, rawUpdate(byte(i>>8), byte(i)))
		if _, ok := c.take(addr, uint16(i)); !ok {
			t.Fatalf("request %d not found", i)
		}
	}
	if n := len(c.order); n > c.orderLimit() {
		t.Fatalf("order holds %d keys after 100000 claimed requests, limit %d", n, c.orderLimit())
	}
	if len(c.entries) != 0 {
		t.Fatalf("%d entries left", len(c.entries))
	}
}

// The same pending request sent again is not queued twice.
func TestRawCaptureRepeatedPutQueuedOnce(t *testing.T) {
	c := newTestRawCapture(16)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4242}
	for range 1000 {
		c.put(addr, rawUpdate(0x00, 0x07))
	}
	if len(c.order) != 1 || len(c.entries) != 1 {
		t.Fatalf("order %d, entries %d after one request sent 1000 times", len(c.order), len(c.entries))
	}
}

// Compaction keeps the pending keys and their order: the oldest pending one
// is still evicted first.
func TestRawCaptureCompactionKeepsEvictionOrder(t *testing.T) {
	c := newTestRawCapture(4)
	a := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}
	c.put(a, rawUpdate(0x00, 0x01)) // pending, oldest
	c.put(a, rawUpdate(0x00, 0x02)) // pending
	c.put(a, rawUpdate(0x00, 0x03))
	c.take(a, 3)
	c.put(a, rawUpdate(0x00, 0x03)) // claimed and sent again: newest
	for i := range c.orderLimit() { // claimed traffic until a compaction
		b := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 1000 + i}
		c.put(b, rawUpdate(0x00, 0x09))
		c.take(b, 9)
	}
	var pending []uint16 // the pending keys in c.order, in its order
	for _, k := range c.order {
		if _, ok := c.entries[k]; ok {
			pending = append(pending, k.id)
		}
	}
	if !slices.Equal(pending, []uint16{1, 2, 3}) || len(c.order) > c.orderLimit() {
		t.Fatalf("after compaction: pending %v, order %d keys", pending, len(c.order))
	}
	c.put(a, rawUpdate(0x00, 0x04))
	c.put(a, rawUpdate(0x00, 0x05)) // full: evicts id 1
	if _, ok := c.take(a, 1); ok {
		t.Fatal("the oldest pending entry (id 1) was not evicted")
	}
	for _, id := range []uint16{2, 3, 4, 5} {
		if _, ok := c.take(a, id); !ok {
			t.Fatalf("id %d evicted", id)
		}
	}
}
