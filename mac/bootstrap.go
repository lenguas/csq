package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// With a retained utun, Darwin can reject interface-bound lookups even when
// the physical default route still exists. Mirror each missing half only for
// sockets explicitly bound to the physical interface during engine startup.
func bootstrapRoutes(p physicalPath, tunnel string, run runner, lookup func(string, string) bool, log *debugLog) func() {
	var added []string
	route := func(op, prefix string) error {
		return run("", "/sbin/route", "-q", "-n", op, "-inet", "-net", "-ifscope", p.iface, prefix, p.gateway)
	}
	release := func() {
		var pending []string
		for _, prefix := range added {
			if route("delete", prefix) != nil {
				pending = append(pending, prefix)
				log.event("bootstrap scoped route cleanup failed prefix=%s", prefix)
			}
		}
		added = pending
	}
	if p.gateway == "" || tunnel == "" {
		return release
	}
	for _, half := range []struct{ prefix, addr string }{{"0.0.0.0/1", "77.88.8.8"}, {"128.0.0.0/1", "195.208.4.1"}} {
		if lookup(p.iface, half.addr) || !lookup("", half.addr) {
			continue
		}
		if err := route("add", half.prefix); err != nil {
			log.event("bootstrap scoped route add failed prefix=%s reason=%s", half.prefix, debugReason(err))
			continue
		}
		added = append(added, half.prefix)
		physical := lookup(p.iface, half.addr)
		preserved := lookup("", half.addr)
		log.event("bootstrap prefix=%s physical_ok=%t tunnel_preserved=%t", half.prefix, physical, preserved)
		if !preserved {
			release()
			break
		}
	}
	return release
}

func bootstrapLookup(ctx context.Context, tunnel string) func(string, string) bool {
	return func(scope, addr string) bool {
		sub, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		args := []string{"-n", "get"}
		expected := tunnel
		if scope != "" {
			args = append(args, "-ifscope", scope)
			expected = scope
		}
		b, err := exec.CommandContext(sub, "/sbin/route", append(args, addr)...).Output()
		return err == nil && routeMatches(string(b), expected)
	}
}

// Only emit known labels. Engine errors can contain private URLs and tokens.
func setupDetails(line string) (string, string) {
	stage, cause := "unknown", "unknown"
	for _, pair := range [][2]string{{"messages.getCallToken", "vk_call_token"}, {"auth.anonymLogin", "calls_login"}, {"system.getInfo", "calls_info"}, {"vchat.startConversation", "start_call"}, {"vchat.getConversationParams", "call_params"}, {"ошибка разбора пира", "peer_resolution"}} {
		if strings.Contains(line, pair[0]) {
			stage = pair[1]
			break
		}
	}
	lower := strings.ToLower(line)
	for _, pair := range [][2]string{{"timed out", "timeout"}, {"timeout", "timeout"}, {"dns", "dns"}, {"no route", "no_route"}, {"unreachable", "unreachable"}, {"certificate", "certificate"}, {"connect", "connect"}, {"http-запрос", "http_request"}, {"json", "invalid_json"}} {
		if strings.Contains(lower, pair[0]) {
			cause = pair[1]
			break
		}
	}
	return stage, cause
}
