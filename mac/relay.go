package main

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Only connected public UDP sockets of our own child qualify. The local
// packet bridge and unconnected DNS sockets must never create exceptions.
func relayPeers(list string) []string {
	seen := make(map[netip.Addr]bool)
	var hosts []string
	for _, line := range strings.Split(list, "\n") {
		if !strings.HasPrefix(line, "n") {
			continue
		}
		_, remote, ok := strings.Cut(line, "->")
		if !ok {
			continue
		}
		peer, err := netip.ParseAddrPort(strings.TrimSpace(remote))
		ip := peer.Addr()
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || peer.Port() == 53 || seen[ip] {
			continue
		}
		seen[ip] = true
		hosts = append(hosts, ip.String())
	}
	return hosts
}

func gateway(route string) string {
	for _, line := range strings.Split(route, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "gateway:" && validIP(f[1]) {
			return f[1]
		}
	}
	return ""
}

func relayRoute(run runner, iface, gw, host, op string) error {
	return run("", "/sbin/route", "-q", "-n", op, "-inet", "-host", "-ifscope", iface, host, gw)
}

// Keep host routes scoped to physical-interface sockets. Never replace or
// delete a pre-existing route. Clean up only the ones we successfully added.
type relayPins struct {
	log       *debugLog
	iface, gw string
	owned     map[string]bool
	run       runner
}

func newRelayPins(iface, gw string) *relayPins {
	return &relayPins{iface: iface, gw: gw, owned: make(map[string]bool), run: command}
}
func (p *relayPins) sync(hosts []string) {
	if p.gw == "" {
		return
	}
	live := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		live[host] = true
		if !p.owned[host] && relayRoute(p.run, p.iface, p.gw, host, "add") == nil {
			p.owned[host] = true
		}
	}
	for host := range p.owned {
		if !live[host] && relayRoute(p.run, p.iface, p.gw, host, "delete") == nil {
			delete(p.owned, host)
		}
	}
}
func (p *relayPins) close() {
	p.sync(nil)
	if len(p.owned) > 0 {
		fmt.Println("Could not remove all physical relay routes")
	}
}
func (p *relayPins) refresh(ctx context.Context, pid int) []string {
	sub, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(sub, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-i4UDP", "-Fn").Output()
	hosts := relayPeers(string(out))
	// A transient lsof failure or a worker handover is not proof the old routes are obsolete.
	if err == nil && len(hosts) > 0 {
		p.sync(hosts)
	}
	p.log.event("relay scan ok=%t peers=%d scoped_routes=%d", err == nil, len(hosts), len(p.owned))
	return hosts
}

func checkRelayPaths(ctx context.Context, iface string, hosts []string) int {
	good := 0
	sub, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for _, host := range hosts {
		b, e := exec.CommandContext(sub, "/sbin/route", "-n", "get", "-ifscope", iface, host).Output()
		if e == nil && routeMatches(string(b), iface) {
			good++
		}
	}
	fmt.Printf("Physical relay routes verified %d/%d\n", good, len(hosts))
	return good
}
