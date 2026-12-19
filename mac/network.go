package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type session struct {
	port    int
	ip, dns string
}

var portRE = regexp.MustCompile(`\(порт (\d+)\)`)
var ipRE = regexp.MustCompile(`Tunnel IP: ([0-9.]+)(?:/\d+)?(?: \| DNS: ([0-9.,]+))?`)

func validIP(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.Is4() && a.IsGlobalUnicast()
}
func (s *session) observe(l string) bool {
	if m := portRE.FindStringSubmatch(l); m != nil && s.port == 0 {
		s.port, _ = strconv.Atoi(m[1])
	}
	if m := ipRE.FindStringSubmatch(l); m != nil {
		s.ip = m[1]
		s.dns = strings.Split(m[2], ",")[0]
		if s.dns == "" {
			s.dns = "1.1.1.1"
		}
	}
	return s.port > 0 && s.port <= 65535 && validIP(s.ip) && validIP(s.dns)
}

// Darwin utun prepends an address family in network byte order. The client
// expects one raw IPv4 packet per datagram. IPv6 has no upstream transport.
func forward(dst io.Writer, src io.Reader, outbound bool) error {
	buf := make([]byte, 65539)
	for {
		start := 4
		if outbound {
			start = 0
		}
		n, e := src.Read(buf[start:])
		if e != nil {
			return e
		}
		end := start + n
		if end < 24 || outbound && binary.BigEndian.Uint32(buf) != 2 {
			continue
		}
		ip := buf[4:end]
		h := int(ip[0]&15) * 4
		if ip[0]>>4 != 4 || h < 20 || h > len(ip) || int(binary.BigEndian.Uint16(ip[2:])) != len(ip) {
			continue
		}
		frame := ip
		if !outbound {
			binary.BigEndian.PutUint32(buf, 2)
			frame = buf[:end]
		}
		written, e := dst.Write(frame)
		if e != nil {
			return e
		}
		if written != len(frame) {
			return io.ErrShortWrite
		}
	}
}

type runner func(input, path string, args ...string) error

func command(input, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	out, e := cmd.CombinedOutput()
	return commandResult(path, args, string(out), e)
}

// route may omit the prefix length in its confirmation. Strip only the
// trailing punctuation so IPv6 addresses ending in :: remain intact.
func matchesDestination(requested, printed string) bool {
	value, ok := strings.CutSuffix(printed, ":")
	if !ok {
		return false
	}
	prefix, err := netip.ParsePrefix(requested)
	if err != nil {
		return false
	}
	if actual, err := netip.ParsePrefix(value); err == nil {
		return actual == prefix
	}
	addr, err := netip.ParseAddr(value)
	return err == nil && addr == prefix.Addr()
}

// Some macOS versions print a confirmation even with route -q. Accept only
// the requested operation and interface. Keep errors such as "File exists".
func commandResult(path string, args []string, out string, e error) error {
	if e != nil {
		return fmt.Errorf("%s %v: %w %s", path, args, e, out)
	}
	out = strings.TrimSpace(out)
	if path == "/sbin/route" && len(args) == 9 && args[4] == "-host" {
		if strings.Join(strings.Fields(out), " ") == args[2]+" host "+args[7]+": gateway "+args[8] {
			return nil
		}
	}
	if path == "/sbin/route" && len(args) == 9 && args[4] == "-net" && args[5] == "-ifscope" {
		fields := strings.Fields(out)
		if len(fields) == 5 && fields[0] == args[2] && fields[1] == "net" && matchesDestination(args[7], fields[2]) && fields[3] == "gateway" && fields[4] == args[8] {
			return nil
		}
	}
	if path == "/sbin/route" && out != "" && len(args) == 7 {
		fields := strings.Fields(out)
		if len(fields) == 5 && fields[0] == args[2] && fields[1] == "net" && matchesDestination(args[4], fields[2]) && fields[3] == "gateway" && fields[4] == args[6] {
			return nil
		}
	}
	if (path == "/usr/sbin/scutil" || path == "/sbin/route") && out != "" {
		return fmt.Errorf("%s: %s", path, out)
	}
	return nil
}

const dnsKey = "State:/Network/Service/csq-mac/DNS"

func configure(run runner, name string, s session) (func(), error) {
	var undo []func() error
	cleanup := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			if e := undo[i](); e != nil {
				fmt.Fprintln(os.Stderr, "cleanup:", e)
			}
		}
	}
	fail := func(e error) (func(), error) { cleanup(); return nil, e }
	if !regexp.MustCompile(`^utun[0-9]+$`).MatchString(name) || !validIP(s.ip) || !validIP(s.dns) {
		return fail(fmt.Errorf("invalid tunnel configuration"))
	}
	if e := run("", "/sbin/ifconfig", name, "inet", s.ip, s.ip, "netmask", "255.255.255.255", "mtu", "1400", "up"); e != nil {
		return fail(e)
	}
	if e := run("", "/sbin/ifconfig", name, "inet6", "fd31:6373:7100::1/128", "alias"); e != nil {
		return fail(e)
	}
	for _, prefix := range []string{"::/1", "8000::/1", "0.0.0.0/1", "128.0.0.0/1"} {
		family := "-inet"
		if strings.Contains(prefix, ":") {
			family = "-inet6"
		}
		route := func(op string) error {
			return run("", "/sbin/route", "-q", "-n", op, family, prefix, "-interface", name)
		}
		if e := route("add"); e != nil {
			return fail(e)
		}
		undo = append(undo, func() error { return route("delete") })
	}
	script := "d.init\nd.add ServerAddresses * " + s.dns + "\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchOrders * # 1\nset " + dnsKey + "\n"
	undo = append(undo, func() error { return run("remove "+dnsKey+"\n", "/usr/sbin/scutil") })
	if e := run(script, "/usr/sbin/scutil"); e != nil {
		return fail(e)
	}
	return cleanup, nil
}
func removeDNS() error { return command("remove "+dnsKey+"\n", "/usr/sbin/scutil") }
