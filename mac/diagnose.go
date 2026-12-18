package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

type countedWriter struct {
	io.Writer
	packets atomic.Uint64
}

func (w *countedWriter) Write(p []byte) (int, error) {
	n, e := w.Writer.Write(p)
	if e == nil && n == len(p) {
		w.packets.Add(1)
	}
	return n, e
}

func routeMatches(out, iface string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "interface:" {
			return f[1] == iface
		}
	}
	return false
}

func diagnose(parent context.Context, name string, s session, tx, rx *countedWriter, stats *engineStats, fail chan<- error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Second):
	}
	fmt.Println("CSQ diagnostics begin")
	defer finishDiagnostics(parent, tx, rx, stats, fail)
	for _, dst := range []string{s.dns, "1.1.1.1", "208.67.222.222"} {
		b, e := exec.CommandContext(ctx, "/sbin/route", "-n", "get", dst).Output()
		if e != nil || !routeMatches(string(b), name) {
			stats.log.event("diagnostics route mismatch; skipping checks")
			fmt.Println("Unexpected route for", dst, "— skipping probes")
			return
		}
	}
	fmt.Println("Both IPv4 halves and DNS route through", name)
	run := func(label, path string, args ...string) bool {
		sub, stop := context.WithTimeout(ctx, 7*time.Second)
		defer stop()
		b, e := exec.CommandContext(sub, path, args...).Output()
		ok := e == nil
		if path == "/usr/bin/dscacheutil" {
			ok = ok && strings.Contains(string(b), "ip_address: ")
		}
		stats.log.event("diagnostics %s ok=%t", label, ok)
		if ok {
			fmt.Println(label, "OK")
		} else if e == nil {
			fmt.Println(label, "no IPv4 address")
		} else {
			fmt.Println(label, "failed", e)
		}
		return ok
	}
	// Direct HTTPS skips DNS. Ignore user curl configuration and proxies.
	https := func(host string) bool {
		return run("HTTPS "+host, "/usr/bin/curl", "-q", "-4", "--noproxy", "*", "--interface", name, "--max-time", "6", "-s", "-o", "/dev/null", "-I", "https://"+host+"/")
	}
	direct := https("1.1.1.1")
	// Query the advertised resolver from the assigned IPv4 address.
	resolver := &net.Resolver{PreferGo: true, Dial: func(c context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		if strings.HasPrefix(network, "tcp") {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(s.ip)}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(s.ip)}
		}
		return d.DialContext(c, network, net.JoinHostPort(s.dns, "53"))
	}}
	dnsctx, stop := context.WithTimeout(ctx, 5*time.Second)
	ips, e := resolver.LookupIP(dnsctx, "ip4", "example.com.")
	stop()
	stats.log.event("diagnostics VPN DNS ok=%t", e == nil && len(ips) > 0)
	if e == nil && len(ips) > 0 {
		fmt.Println("VPN DNS OK")
	} else {
		fmt.Println("VPN DNS failed")
	}
	system := run("macOS DNS", "/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com")
	web := https("example.com")
	if ctx.Err() != nil {
		fmt.Println("Diagnostics interrupted or timed out")
		return
	}
	switch {
	case web:
		fmt.Println("Web request succeeded. Ping can still time out if ICMP is filtered.")
	case direct && !system:
		fmt.Println("HTTPS by IP works. Check macOS DNS selection.")
	case tx.packets.Load() == 0:
		fmt.Println("No outbound IPv4 packets reached the engine.")
	case rx.packets.Load() == 0:
		fmt.Println("No IPv4 packets returned from the engine. Check relay and server connectivity.")
	default:
		fmt.Println("HTTPS failed. Packet counts alone cannot confirm connectivity.")
	}
}

// Only explicit --diagnose runs can stop the tunnel on an empty return path.
func finishDiagnostics(parent context.Context, tx, rx *countedWriter, stats *engineStats, fail chan<- error) {
	stats.report()
	fmt.Printf("IPv4 packets to engine %d, back to Mac %d\nCSQ diagnostics end\n", tx.packets.Load(), rx.packets.Load())
	if fail != nil && parent.Err() == nil && rx.packets.Load() == 0 {
		select {
		case fail <- fmt.Errorf("no return traffic during diagnostics, disconnecting"):
		default:
		}
	}
}
