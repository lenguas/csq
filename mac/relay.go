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
func pinRelays(run runner, iface, gw string, hosts []string) (func(), int) {
	var added []string
	for _, host := range hosts {
		if err := relayRoute(run, iface, gw, host, "add"); err == nil {
			added = append(added, host)
		}
	}
	return func() {
		for _, host := range added {
			if err := relayRoute(run, iface, gw, host, "delete"); err != nil {
				fmt.Println("Could not remove one physical relay route")
			}
		}
	}, len(added)
}

func prepareRelays(ctx context.Context, pid int, iface, gw string) (func(), []string) {
	sub, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(sub, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-i4UDP", "-Fn").Output()
	hosts := relayPeers(string(out))
	if err != nil || len(hosts) == 0 || gw == "" {
		fmt.Println("No relay routes added. Physical gateway or active UDP endpoints unavailable.")
		return func() {}, nil
	}
	cleanup, n := pinRelays(command, iface, gw, hosts)
	fmt.Printf("Active UDP relay addresses %d, new scoped routes %d via %s\n", len(hosts), n, iface)
	return cleanup, hosts
}

func checkRelayPaths(ctx context.Context, iface string, hosts []string) {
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
}
