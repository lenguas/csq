package main

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
)

func TestEngineDNS(t *testing.T) {
	srv, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	c, e := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	go func() {
		b := make([]byte, 512)
		n, a, e := srv.ReadFromUDP(b)
		if e != nil {
			return
		}
		b = b[:n]
		if n != 57 || binary.BigEndian.Uint16(b[2:]) != 57 || binary.BigEndian.Uint16(b[22:]) != 53 {
			t.Error("invalid DNS request")
			return
		}
		for i := 12; i < 16; i++ {
			b[i], b[i+4] = b[i+4], b[i]
		}
		for i := 20; i < 22; i++ {
			b[i], b[i+2] = b[i+2], b[i]
		}
		b[30] |= 128
		srv.WriteToUDP(b, a)
	}()
	if !probeEngine(context.Background(), c, session{1234, "10.1.2.3", "77.88.8.8"}) {
		t.Fatal("missing response")
	}
}
func TestEngineStats(t *testing.T) {
	var e engineStats
	e.observe(`__CSQTT_EVENT__|STATS|{"active":3,"bytes_up":120,"bytes_down":88}`)
	if s := e.latest.Load(); s == nil || s.Active != 3 || s.Up != 120 || s.Down != 88 {
		t.Fatal("stats")
	}
}

func TestDiagnosticRedaction(t *testing.T) {
	var stats engineStats
	stats.observe("[TURN][RETRY] " + exampleToken)
	if v := stats.hint.Load(); v == nil || *v != "relay retry" {
		t.Fatal("expected a fixed diagnostic label")
	}
}

func TestDiagnosticsDisconnectPolicy(t *testing.T) {
	ctx := context.Background()
	tx, rx := new(countedWriter), new(countedWriter)
	stats := new(engineStats)
	// Production completes normally even when no packets have returned.
	finishDiagnostics(ctx, tx, rx, stats, nil)
	failures := make(chan error, 1)
	finishDiagnostics(ctx, tx, rx, stats, failures)
	if len(failures) != 1 {
		t.Fatal("explicit diagnostics should stop a dead tunnel")
	}
	<-failures
	rx.packets.Add(1)
	finishDiagnostics(ctx, tx, rx, stats, failures)
	if len(failures) != 0 {
		t.Fatal("healthy tunnel should stay up")
	}
}
