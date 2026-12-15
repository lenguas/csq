package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSealedLink(t *testing.T) {
	key := sha256.Sum256([]byte(seed))
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	data := aead.Seal(iv, iv, []byte("connect?host=example.org&peer=443&password=x%2By"), nil)
	link := func() string { return "csqtt://" + base64.RawURLEncoding.EncodeToString(data) }
	c, e := parseLink(link())
	if e != nil || c.Line != "2.5" || c.Host != "example.org" || c.Password != "x+y" {
		t.Fatal(e)
	}
	data[14] ^= 1
	if _, e = parseLink(link()); e == nil {
		t.Fatal("modified link accepted")
	}
}
func TestToken(t *testing.T) {
	token := "vk1.a." + strings.Repeat("x", 24)
	v, e := readVK(token)
	if e != nil || strings.Contains(v.bootLine(), token) || !strings.HasPrefix(v.bootLine(), "VK_JS_BOOTSTRAP:") {
		t.Fatal("bootstrap")
	}
	if _, e = readVK("https://oauth.vk.ru/blank.html#access_token=" + token + "&expires_in=5"); e == nil {
		t.Fatal("expires")
	}
}
func TestHandshake(t *testing.T) {
	ready := make(chan session, 1)
	failed := make(chan error, 1)
	monitor(strings.NewReader("[КЛИЕНТ] Слушаю: 127.0.0.1:3214 (порт 3214) | Пир: example.org\n[КЛИЕНТ] Tunnel IP: 10.1.1.2/32 | DNS: 9.9.9.9,1.1.1.1\n"), ready, failed)
	if len(ready) != 1 || <-ready != (session{3214, "10.1.1.2", "9.9.9.9"}) || len(failed) != 1 {
		t.Fatal("handshake or EOF")
	}
}
func TestAuthRejected(t *testing.T) {
	ready := make(chan session, 1)
	failed := make(chan error, 1)
	monitor(strings.NewReader("FATAL_AUTH\n"), ready, failed)
	if len(ready) != 0 || (<-failed).Error() != "authentication failed" {
		t.Fatal("auth")
	}
}
func TestLoopbackBridge(t *testing.T) {
	pair := func() *net.UDPConn {
		s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		s.SetDeadline(time.Now().Add(3 * time.Second))
		return s
	}
	tunnel, engine := pair(), pair()
	connect := func(s *net.UDPConn) *net.UDPConn {
		c, e := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dev, udp := connect(tunnel), connect(engine)
	go forward(udp, dev, true)
	go forward(dev, udp, false)
	ip := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 1, 1, 2, 1, 1, 1, 1}
	packet := append([]byte{0, 0, 0, 2}, ip...)
	tunnel.WriteToUDP(packet, dev.LocalAddr().(*net.UDPAddr))
	b := make([]byte, 64)
	n, addr, e := engine.ReadFromUDP(b)
	if e != nil || !bytes.Equal(b[:n], ip) {
		t.Fatal("outbound", e)
	}
	engine.WriteToUDP(ip, addr)
	n, _, e = tunnel.ReadFromUDP(b)
	if e != nil || !bytes.Equal(b[:n], packet) {
		t.Fatal("inbound", e)
	}
}
func TestDropMalformedAndIPv6(t *testing.T) {
	for _, p := range [][]byte{{0}, make([]byte, 24), append([]byte{0, 0, 0, 30, 0x60}, make([]byte, 39)...), append([]byte{0, 0, 0, 2, 0x45, 0, 0, 99}, make([]byte, 16)...)} {
		var out bytes.Buffer
		if e := forward(&out, bytes.NewReader(p), true); e != io.EOF || out.Len() != 0 {
			t.Fatal("forwarded invalid packet")
		}
	}
}
func TestCleanup(t *testing.T) {
	for failAt := 0; failAt <= 7; failAt++ {
		var added, deleted []string
		calls := 0
		dns := false
		run := func(in, path string, args ...string) error {
			calls++
			if failAt == calls {
				return errors.New("simulated failure")
			}
			if path == "/sbin/route" {
				if args[2] == "add" {
					added = append(added, args[4])
				} else {
					deleted = append(deleted, args[4])
				}
			}
			if strings.Contains(in, "set "+dnsKey) {
				dns = true
			}
			if strings.HasPrefix(in, "remove ") {
				dns = false
			}
			return nil
		}
		cleanup, e := configure(run, "utun5", session{1000, "10.1.1.2", "9.9.9.9"})
		if failAt == 0 {
			if e != nil || !dns || len(added) != 4 {
				t.Fatal("setup", e)
			}
			cleanup()
		} else if e == nil {
			t.Fatal("expected failure")
		}
		slices.Reverse(added)
		if !slices.Equal(added, deleted) || dns {
			t.Fatal("rollback", failAt, added, deleted)
		}
	}
}
func TestRejectInvalidConfig(t *testing.T) {
	_, e := configure(func(string, string, ...string) error { t.Fatal("ran command"); return nil }, "utun1", session{1089, "10.0.0.2", "1.1.1.1\nremove x"})
	if e == nil {
		t.Fatal("invalid DNS accepted")
	}
}

func TestMacRouteConfirmation(t *testing.T) {
	run := func(input, path string, args ...string) error {
		if path != "/sbin/route" {
			return nil
		}
		return commandResult(path, args, args[2]+" net "+args[4]+": gateway utun4\n", nil)
	}
	cleanup, e := configure(run, "utun4", session{1234, "10.0.0.2", "9.9.9.9"})
	if e != nil {
		t.Fatal(e)
	}
	cleanup()
	args := []string{"-q", "-n", "add", "-inet6", "::/1", "-interface", "utun4"}
	const msg = "add net ::/1: gateway utun4"
	if e := commandResult("/sbin/route", args, msg, nil); e != nil {
		t.Fatal(e)
	}
	if e := commandResult("/sbin/route", args, msg, errors.New("exit status 1")); e == nil {
		t.Fatal("ignored exit code")
	}
	for _, bad := range []string{msg + ": File exists", msg + "\nroute: write to routing socket: File exists", "add net ::/1: gateway utun3", "Permission denied"} {
		if commandResult("/sbin/route", args, bad, nil) == nil {
			t.Fatal("ignored", bad)
		}
	}
	if commandResult("/usr/sbin/scutil", nil, "No such key", nil) == nil {
		t.Fatal("ignored scutil failure")
	}
}

func TestRouteDestinationFormats(t *testing.T) {
	for _, tc := range []struct{ family, prefix, displayed string }{
		{"-inet", "0.0.0.0/1", "0.0.0.0"},
		{"-inet", "128.0.0.0/1", "128.0.0.0"},
		{"-inet6", "::/1", "::"},
		{"-inet6", "8000::/1", "8000::"},
	} {
		for _, op := range []string{"add", "delete"} {
			args := []string{"-q", "-n", op, tc.family, tc.prefix, "-interface", "utun4"}
			for _, dst := range []string{tc.displayed, tc.prefix} {
				msg := op + " net " + dst + ": gateway utun4"
				if err := commandResult("/sbin/route", args, msg, nil); err != nil {
					t.Error(err)
				}
			}
			for _, dst := range []string{tc.displayed + "/2", "10.0.0.0", "invalid"} {
				if commandResult("/sbin/route", args, op+" net "+dst+": gateway utun4", nil) == nil {
					t.Errorf("accepted wrong destination %s", dst)
				}
			}
		}
	}
}

func TestProbeRouteAndCounters(t *testing.T) {
	if !routeMatches("   interface: utun4\n", "utun4") || routeMatches("interface: utun40", "utun4") || routeMatches("interface: en0", "utun4") {
		t.Fatal("route check")
	}
	data := append([]byte{0, 0, 0, 2, 0x45, 0, 0, 20}, make([]byte, 16)...)
	w := &countedWriter{Writer: io.Discard}
	forward(w, bytes.NewReader(data), true)
	data[3] = 30
	forward(w, bytes.NewReader(data), true)
	if w.packets.Load() != 1 {
		t.Fatal("invalid count")
	}
}
