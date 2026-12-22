package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRecoveryDelayAndReset(t *testing.T) {
	var r recovery
	var delays []int
	calls := 0
	err := r.supervise(context.Background(), false, func() error {
		calls++
		if calls == 1 || calls == 8 {
			r.active("utun4", physicalPath{iface: "en0"}, session{})
			if calls == 8 {
				r.since = time.Now().Add(-3 * time.Minute)
			}
		}
		if calls == 9 {
			return authFailure("rejected")
		}
		return errors.New("engine stopped")
	}, func(_ context.Context, d time.Duration) { delays = append(delays, int(d/time.Second)) })
	if err != authFailure("rejected") || !slices.Equal(delays, []int{1, 2, 4, 8, 16, 30, 30, 1}) {
		t.Fatal(delays, err)
	}
}

func TestNoRetryOnInitialErrorOrDiagnostic(t *testing.T) {
	for _, strict := range []bool{false, true} {
		r := recovery{connected: strict}
		failure := errors.New("setup error")
		if r.supervise(context.Background(), strict, func() error { return failure }, func(context.Context, time.Duration) { t.Fatal("unexpected retry") }) != failure {
			t.Fatal("failure lost")
		}
	}
}

func TestDownWhileReconnecting(t *testing.T) {
	dir, e := os.MkdirTemp("/tmp", "csq-retry-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	r := recovery{connected: true}
	r.status.Store("active")
	closeSocket, e := serveControl(path, r.summary, cancel)
	if e != nil {
		t.Fatal(e)
	}
	defer closeSocket()
	attempts := 0
	err := r.supervise(ctx, false, func() error { attempts++; return errors.New("relay lost") }, func(ctx context.Context, d time.Duration) {
		msg, e := control(path, "status")
		if e != nil || !strings.Contains(msg, "reconnecting") || !strings.Contains(msg, "relay lost") {
			t.Fatal(msg, e)
		}
		if _, e = control(path, "down"); e != nil {
			t.Fatal(e)
		}
		waitRetry(ctx, time.Minute)
	})
	if err != nil || attempts != 1 || ctx.Err() != context.Canceled {
		t.Fatal(attempts, err, ctx.Err())
	}
}

func TestHealthDebounce(t *testing.T) {
	var h health
	for i := 0; i < 100; i++ {
		if send, err := h.sample(0, 0, false); send || err != nil {
			t.Fatal("idle restart")
		}
	}
	if err := h.pathChanged(true); err != nil {
		t.Fatal("premature handover")
	}
	h.pathChanged(false)
	if err := h.pathChanged(true); err != nil {
		t.Fatal("path counter failed to reset")
	}
	if err := h.pathChanged(true); err == nil {
		t.Fatal("missed network change")
	}
}

func TestFastStallDeadlines(t *testing.T) {
	for _, dead := range []bool{false, true} {
		limit := 30 * time.Second
		if dead {
			limit = 12 * time.Second
		}
		var h health
		for elapsed := probeInterval; elapsed <= limit; elapsed += probeInterval {
			send, err := h.sample(1, 0, dead)
			if send != (elapsed <= 9*time.Second || elapsed == 24*time.Second) || (err != nil) != (elapsed == limit) {
				t.Fatal(elapsed, dead, send, err)
			}
		}
	}
}

// Replay the observed 21:50:08–21:50:38 counter changes, placing the
// warning at +23 s and the first known new inbound packets at +30 s.
func TestRelayRetryBeforeRestart(t *testing.T) {
	h := health{tx: 171775, rx: 228685}
	start := time.Now()
	var scans []int
	var warnings uint64
	for sec := 1; sec <= 30; sec++ {
		if sec == 23 {
			warnings = 7
		}
		send := false
		if time.Duration(sec)*time.Second%probeInterval == 0 {
			tx, rx := uint64(171823), uint64(228685)
			if sec >= 20 {
				tx = 171888
			}
			if sec == 30 {
				tx, rx = 172693, 229158
			}
			var err error
			send, err = h.sample(tx, rx, false)
			if err != nil {
				t.Fatal("restarted before relay recovered", sec, err)
			}
		}
		if h.refreshDue(start.Add(time.Duration(sec)*time.Second), warnings, send, false) {
			scans = append(scans, sec)
		}
	}
	if h.missed != 0 || !slices.Equal(scans, []int{3, 6, 9, 12, 15, 18, 21, 24, 27}) {
		t.Fatal(h.missed, scans)
	}
}

func TestRelayWarningBurst(t *testing.T) {
	var h health
	now := time.Now()
	if !h.refreshDue(now, 1, false, false) || h.refreshDue(now.Add(time.Second), 7, false, false) || !h.refreshDue(now.Add(probeInterval), 7, false, false) || h.refreshDue(now.Add(time.Minute), 7, false, false) {
		t.Fatal("warning scans not coalesced")
	}
	if !h.refreshDue(now.Add(time.Minute), 7, false, true) {
		t.Fatal("periodic refresh skipped")
	}
}
func TestRepairOnlyMissingRoute(t *testing.T) {
	adds := 0
	err := repairIPv4(func(_, path string, args ...string) error {
		adds++
		if path != "/sbin/route" || args[2] != "add" || args[4] != "128.0.0.0/1" || args[6] != "utun4" {
			t.Fatal(args)
		}
		return nil
	}, "utun4", func(prefix string) (string, error) {
		if prefix == "0.0.0.0/1" {
			return "interface: utun4", nil
		}
		return "interface: en0", nil
	})
	if err != nil || adds != 1 {
		t.Fatal(adds, err)
	}
}

// Exercise a real nonblocking packet descriptor with two successive engines.
// No privileged interface or changes to the host routing table are needed.
func TestPacketPumpsSurviveEngineReplacement(t *testing.T) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		if e := syscall.SetNonblock(fd, true); e != nil {
			t.Fatal(e)
		}
	}
	peer := os.NewFile(uintptr(pair[0]), "test peer")
	defer peer.Close()
	s := session{1, "10.0.0.1", "1.1.1.1"}
	lease := tunnelLease{dev: os.NewFile(uintptr(pair[1]), "test tunnel"), config: s}
	defer lease.close()
	for i := 0; i < 2; i++ {
		srv, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer srv.Close()
		udp, e := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
		if e != nil {
			t.Fatal(e)
		}
		s.port = srv.LocalAddr().(*net.UDPAddr).Port
		if e = lease.ensure(s); e != nil {
			t.Fatal(e)
		}
		ch := make(chan error, 2)
		stop := lease.startPumps(udp, &countedWriter{Writer: udp}, &countedWriter{Writer: lease.dev}, ch)
		deadline := time.Now().Add(2 * time.Second)
		srv.SetDeadline(deadline)
		peer.SetDeadline(deadline)
		packet := dnsPacket(s)
		frame := append([]byte{0, 0, 0, 2}, packet...)
		if _, e = peer.Write(frame); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 1024)
		n, a, e := srv.ReadFromUDP(b)
		if e != nil || !slices.Equal(b[:n], packet) {
			t.Fatal(i, e)
		}
		if _, e = srv.WriteToUDP(packet, a); e != nil {
			t.Fatal(e)
		}
		n, e = peer.Read(b)
		if e != nil || !slices.Equal(b[:n], frame) {
			t.Fatal(i, e)
		}
		stop()
		if len(ch) != 2 || lease.dev == nil {
			t.Fatal("packet pumps did not retire cleanly")
		}
	}
}

func TestFatalSignalsDoNotRetry(t *testing.T) {
	for _, line := range []string{"FATAL_AUTH", "FATAL_PROTOCOL", "[ФАТАЛ] API 5:", "[ФАТАЛ] API 14:", "[ФАТАЛ] API 17:"} {
		failed := make(chan error, 1)
		monitor(strings.NewReader(line+" "+exampleToken+"\n"), make(chan session, 1), failed)
		var rejection authFailure
		if err := <-failed; !errors.As(err, &rejection) || strings.Contains(err.Error(), exampleToken) {
			t.Fatal("missing or unsafe terminal error")
		}
	}
}

func TestStaleWorkerStats(t *testing.T) {
	var stats engineStats
	now := time.Now()
	if stats.unresponsive(now) {
		t.Fatal("missing initial stats")
	}
	stats.latest.Store(&snapshot{Active: 10})
	stats.updated.Store(now.Unix())
	if stats.unresponsive(now.Add(11*time.Second)) || !stats.unresponsive(now.Add(12*time.Second)) {
		t.Fatal("wrong stale threshold")
	}
	stats.latest.Store(&snapshot{})
	if !stats.unresponsive(now) {
		t.Fatal("no workers detected as healthy")
	}
}

func TestFreshReplyCancelsFastRestart(t *testing.T) {
	var h health
	for i := 0; i < 3; i++ {
		if send, err := h.sample(0, 0, true); !send || err != nil {
			t.Fatal(i, err)
		}
	}
	if send, err := h.sample(0, 1, false); send || err != nil || h.missed != 0 {
		t.Fatal("recovered engine was restarted")
	}
}
