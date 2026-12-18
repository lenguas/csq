package main

import (
	"errors"
	"strings"
	"testing"
)

func TestPhysicalRelays(t *testing.T) {
	if gateway(" gateway: 192.168.1.1\n interface: en0") != "192.168.1.1" || gateway("gateway: link#19") != "" {
		t.Fatal("gateway")
	}
	peers := relayPeers("n127.0.0.1:4->127.0.0.1:5\nn*:1234\nn192.168.1.3:4000->203.0.113.1:3478\nn192.168.1.3:4001->203.0.113.1:3478\nn192.168.1.3:4002->77.88.8.8:53\nn192.168.1.3:4003->203.0.113.2:3478\n")
	if strings.Join(peers, ",") != "203.0.113.1,203.0.113.2" {
		t.Fatal(peers)
	}
	var deleted []string
	run := func(in, path string, a ...string) error {
		if a[5] != "-ifscope" || a[6] != "en0" {
			t.Fatal(a)
		}
		if a[2] == "delete" {
			deleted = append(deleted, a[7])
		}
		if a[7] == peers[1] {
			return errors.New("already present")
		}
		return commandResult(path, a, a[2]+" host "+a[7]+": gateway "+a[8], nil)
	}
	pins := newRelayPins("en0", "192.168.1.1")
	pins.run = run
	pins.sync(peers)
	n := len(pins.owned)
	pins.sync(peers)
	pins.sync(peers[1:])
	pins.close()
	if n != 1 || len(deleted) != 1 || deleted[0] != peers[0] {
		t.Fatal("route ownership")
	}
}
