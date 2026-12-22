package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

type snapshot struct {
	Active int
	Up     uint64 `json:"bytes_up"`
	Down   uint64 `json:"bytes_down"`
}
type engineStats struct {
	log      *debugLog
	updated  atomic.Int64
	warnings atomic.Uint64
	latest   atomic.Pointer[snapshot]
	hint     atomic.Pointer[string]
}

func (e *engineStats) observe(line string) {
	for _, pair := range [][2]string{
		{"[СЕТЬ][RETRY]", "local path or socket failure"},
		{"[TURN][RETRY] Квота", "relay quota"},
		{"[TURN][RETRY] Аутентификация", "relay authentication retry"},
		{"[TURN][RETRY]", "relay retry"},
		{"[GETCONF][RETRY]", "server configuration timeout"},
		{"[HANDSHAKE][RETRY]", "handshake timeout"},
		{"__CSQTT_EVENT__|NETWORK_SUSPECT|", "repeated network timeouts"},
		{"__CSQTT_EVENT__|SERVER_RESTART|", "server restart"},
	} {
		if strings.Contains(line, pair[0]) {
			hint := pair[1]
			e.warnings.Add(1)
			if prev := e.hint.Swap(&hint); prev == nil || *prev != hint {
				e.log.event("engine warning=%s", hint)
			}
			break
		}
	}
	if raw, ok := strings.CutPrefix(line, "__CSQTT_EVENT__|STATS|"); ok {
		var s snapshot
		if json.Unmarshal([]byte(raw), &s) == nil {
			e.updated.Store(time.Now().Unix())
			e.latest.Store(&s)
		}
	}
}

// Before the first sample, a missing worker count is inconclusive.
func (e *engineStats) unresponsive(now time.Time) bool {
	v := e.latest.Load()
	return v != nil && (v.Active <= 0 || now.Unix()-e.updated.Load() >= 12)
}

func (e *engineStats) summary() string {
	s := e.latest.Load()
	if s == nil {
		return "unknown"
	}
	return fmt.Sprintf("%d bytes_up=%d bytes_down=%d stats_age_s=%d warnings=%d", s.Active, s.Up, s.Down, time.Now().Unix()-e.updated.Load(), e.warnings.Load())
}
func (e *engineStats) report() {
	if h := e.hint.Load(); h != nil {
		fmt.Println("Last engine warning:", *h)
	}
	if v := e.latest.Load(); v != nil {
		fmt.Printf("Engine workers %d, accepted %d bytes, returned %d bytes\n", v.Active, v.Up, v.Down)
	} else {
		fmt.Println("No engine stats yet")
	}
}

// The local engine speaks raw IPv4 over loopback. Send a DNS A query through
// that exact socket before installing system routes, without using host DNS.
func dnsPacket(s session) []byte {
	b := make([]byte, 40)
	b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	put := binary.BigEndian.PutUint16
	b[0], b[8], b[9] = 0x45, 64, 17
	put(b[2:], uint16(len(b)))
	copy(b[12:16], net.ParseIP(s.ip).To4())
	copy(b[16:20], net.ParseIP(s.dns).To4())
	rand.Read(b[20:22])
	b[20] |= 0xc0
	put(b[22:], 53)
	put(b[24:], uint16(len(b)-20))
	rand.Read(b[28:30])
	b[30] = 1
	b[33] = 1
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 65535 {
		sum = sum>>16 + sum&65535
	}
	put(b[10:], ^uint16(sum))
	return b
}
func replyMatches(b, q []byte) bool {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != 17 || !bytes.Equal(b[12:16], q[16:20]) || !bytes.Equal(b[16:20], q[12:16]) {
		return false
	}
	h := int(b[0]&15) * 4
	return h >= 20 && len(b) >= h+20 && bytes.Equal(b[h:h+2], q[22:24]) && bytes.Equal(b[h+2:h+4], q[20:22]) && bytes.Equal(b[h+8:h+10], q[28:30]) && b[h+10]&128 != 0
}
func probeEngine(ctx context.Context, c *net.UDPConn, s session) bool {
	defer c.SetReadDeadline(time.Time{})
	q := dnsPacket(s)
	buf := make([]byte, 65535)
	for i := 0; i < 4 && ctx.Err() == nil; i++ {
		if _, err := c.Write(q); err != nil {
			return false
		}
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for ctx.Err() == nil {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if replyMatches(buf[:n], q) {
				return true
			}
		}
	}
	return false
}
