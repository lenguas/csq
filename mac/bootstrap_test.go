package main

import (
	"errors"
	"slices"
	"testing"
)

func TestBootstrapRouteOwnership(t *testing.T) {
	p := physicalPath{iface: "en0", gateway: "192.168.1.1"}
	var calls []string
	run := func(_, path string, a ...string) error {
		if path != "/sbin/route" || len(a) != 9 || a[4] != "-net" || a[5] != "-ifscope" || a[6] != p.iface || a[8] != p.gateway {
			t.Fatal(path, a)
		}
		calls = append(calls, a[2]+" "+a[7])
		if a[7] == "128.0.0.0/1" {
			return errors.New("already present")
		}
		return commandResult(path, a, a[2]+" net 0.0.0.0: gateway "+p.gateway, nil)
	}
	lookup := func(scope, addr string) bool { return scope == "" || addr == "77.88.8.8" && len(calls) > 0 }
	release := bootstrapRoutes(p, "utun5", run, lookup, nil)
	release()
	release()
	if !slices.Equal(calls, []string{"add 0.0.0.0/1", "add 128.0.0.0/1", "delete 0.0.0.0/1"}) {
		t.Fatal(calls)
	}
}

func TestBootstrapSkipAndRollback(t *testing.T) {
	p := physicalPath{iface: "en0", gateway: "192.168.1.1"}
	var calls []string
	run := func(_, path string, a ...string) error { calls = append(calls, a[2]); return nil }
	for _, ok := range []bool{true, false} {
		bootstrapRoutes(p, "utun5", run, func(scope, addr string) bool { return ok }, nil)()
	}
	if len(calls) > 0 {
		t.Fatal("modified working or unrelated route")
	}
	release := bootstrapRoutes(p, "utun5", run, func(scope, addr string) bool { return scope == "" && len(calls) == 0 }, nil)
	if !slices.Equal(calls, []string{"add", "delete"}) {
		t.Fatal("missing immediate rollback", calls)
	}
	release()
	if len(calls) != 2 {
		t.Fatal(calls)
	}
}

func TestSetupLabels(t *testing.T) {
	for _, c := range [][3]string{
		{"messages.getCallToken: HTTP-запрос: operation timed out", "vk_call_token", "timeout"},
		{"auth.anonymLogin: dns error", "calls_login", "dns"},
		{"ошибка разбора пира: no route to host", "peer_resolution", "no_route"},
		{"unknown private failure", "unknown", "unknown"},
	} {
		stage, cause := setupDetails("[ФАТАЛ] " + c[0] + " " + exampleToken)
		if stage != c[1] || cause != c[2] {
			t.Fatal(stage, cause)
		}
	}
}
