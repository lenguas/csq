package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// A DHCP renewal can change the address without changing the Wi-Fi interface.
type physicalPath struct{ iface, gateway, address string }

var ethernet = regexp.MustCompile(`(?m)^\s*interface:\s*(en[0-9]+)\s*$`)

func readPath(ctx context.Context) (physicalPath, error) {
	sub, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(sub, "/sbin/route", "-n", "get", "default").Output()
	m := ethernet.FindSubmatch(out)
	if err != nil || m == nil {
		return physicalPath{}, errors.New("no Wi-Fi or Ethernet default route (enN). Check your connection and disconnect other VPNs")
	}
	p := physicalPath{iface: string(m[1]), gateway: gateway(string(out))}
	nic, err := net.InterfaceByName(p.iface)
	if err != nil {
		return physicalPath{}, err
	}
	addresses, err := nic.Addrs()
	if err != nil {
		return physicalPath{}, err
	}
	for _, a := range addresses {
		ip, _, e := net.ParseCIDR(a.String())
		if e == nil && ip.To4() != nil && ip.IsGlobalUnicast() {
			p.address = ip.String()
			return p, nil
		}
	}
	return physicalPath{}, errors.New("waiting for a physical IPv4 address")
}

type authFailure string

func (e authFailure) Error() string { return string(e) }

type recovery struct {
	log       *debugLog
	status    atomic.Value
	connected bool
	since     time.Time
	attempts  int
	detached  bool
}

func (r *recovery) report(msg string) { r.status.Store(msg); fmt.Println(msg) }
func (r *recovery) summary() string   { return r.status.Load().(string) }
func (r *recovery) active(name string, p physicalPath, s session) {
	r.log.event("tunnel active device=%s interface=%s attempts=%d", name, p.iface, r.attempts)
	r.connected = true
	r.since = time.Now()
	r.report(r.activeSummary(name, p, s))
}
func (r *recovery) activeSummary(name string, p physicalPath, s session) string {
	return fmt.Sprintf("CSQ active on %s via %s, DNS %s. Reconnect attempts: %d. Status does not retest connectivity.", name, p.iface, s.dns, r.attempts)
}
func waitRetry(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// Only retry a session that made it through setup. A manual down cancels
// both a pending delay and any in-flight reconnect.
func (r *recovery) supervise(ctx context.Context, strict bool, connect func() error, wait func(context.Context, time.Duration)) error {
	delay := time.Second
	for ctx.Err() == nil {
		r.since = time.Time{}
		if r.attempts > 0 {
			r.status.Store(fmt.Sprintf("CSQ reconnecting (attempt %d)", r.attempts))
		}
		r.log.event("connection attempt=%d", r.attempts+1)
		start := time.Now()
		err := connect()
		r.log.event("attempt ended duration=%s reason=%s cancelled=%t", time.Since(start).Round(time.Millisecond), debugReason(err), ctx.Err() != nil)
		if ctx.Err() != nil {
			return nil
		}
		var auth authFailure
		if err == nil || strict || !r.connected || errors.As(err, &auth) {
			return err
		}
		if !r.since.IsZero() && time.Since(r.since) >= 2*time.Minute {
			delay = time.Second
		}
		r.attempts++
		r.log.event("reconnect attempt=%d delay=%s", r.attempts, delay)
		r.report(fmt.Sprintf("CSQ reconnecting (attempt %d in %s): %s", r.attempts, delay, err))
		wait(ctx, delay)
		delay = min(30*time.Second, 2*delay)
	}
	return nil
}

// Preserve the device, routes and DNS while the engine is being replaced.
// The packet pumps must stop before another attempt can use the same device.
type tunnelLease struct {
	dev     *os.File
	cleanup func()
	config  session
	invalid bool
}

func (t *tunnelLease) close() {
	if t.cleanup != nil {
		t.cleanup()
	}
	if t.dev != nil {
		t.dev.Close()
	}
	*t = tunnelLease{}
}
func (t *tunnelLease) ensure(s session) error {
	if !t.invalid && t.dev != nil && t.config.ip == s.ip && t.config.dns == s.dns {
		return nil
	}
	t.close()
	dev, err := openTunnel()
	if err != nil {
		return err
	}
	cleanup, err := configure(command, dev.Name(), s)
	if err != nil {
		dev.Close()
		return err
	}
	t.dev, t.cleanup, t.config = dev, cleanup, s
	return nil
}

const probeInterval = 3 * time.Second

type health struct {
	tx, rx          uint64
	missed, changes int
	warnings        uint64
	lastRefresh     time.Time
}

// Interface lookups are more expensive than reading packet counters.
// Keep their 10-second cadence independent of the faster traffic check.
func (h *health) pathChanged(changed bool) error {
	if !changed {
		h.changes = 0
		return nil
	}
	h.changes++
	if h.changes >= 2 {
		return errors.New("physical network changed or unavailable")
	}
	return nil
}

// Sample every three seconds. A live worker can take nearly 30 seconds
// to repair its relay. Only a dead or silent engine gets the short deadline.
func (h *health) sample(tx, rx uint64, dead bool) (bool, error) {
	if rx != h.rx {
		h.missed = 0
	} else if tx != h.tx || dead || h.missed > 0 {
		h.missed++
	}
	h.tx, h.rx = tx, rx
	if h.missed >= 10 || (dead && h.missed >= 4) {
		return false, errors.New("no return traffic after tunnel probes")
	}
	// Verify a repaired but otherwise idle relay before the longer deadline.
	return (h.missed > 0 && h.missed <= 3) || h.missed == 8, nil
}

// Coalesce warning bursts from different workers into a single relay scan.
// A warning alone must never trigger a full restart.
func (h *health) refreshDue(now time.Time, warnings uint64, probe, periodic bool) bool {
	if !periodic && !probe {
		if h.missed == 0 && warnings == h.warnings {
			return false
		}
		if now.Sub(h.lastRefresh) < probeInterval {
			return false
		}
	}
	h.warnings = warnings
	h.lastRefresh = now
	return true
}

func (lease *tunnelLease) startPumps(udp *net.UDPConn, tx, rx *countedWriter, errorsCh chan<- error) func() {
	dev := lease.dev
	var pumps sync.WaitGroup
	pumps.Add(2)
	go func() { defer pumps.Done(); errorsCh <- forward(tx, dev, true) }()
	go func() { defer pumps.Done(); errorsCh <- forward(rx, udp, false) }()
	return func() {
		udp.Close()
		if dev.SetDeadline(time.Now()) != nil {
			lease.close()
		}
		pumps.Wait()
		if lease.dev != nil && dev.SetDeadline(time.Time{}) != nil {
			lease.close()
		}
	}
}

// Re-add only missing split routes. Never replace another VPN's route.
// configure's original cleanup still owns our interface-specific entries.
func repairRoutes(ctx context.Context, run runner, name string) error {
	sub, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return repairIPv4(run, name, func(prefix string) (string, error) {
		out, err := exec.CommandContext(sub, "/sbin/route", "-n", "get", "-inet", prefix).Output()
		return string(out), err
	})
}
func repairIPv4(run runner, name string, lookup func(string) (string, error)) error {
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		out, err := lookup(prefix)
		if err != nil {
			return err
		}
		if !routeMatches(out, name) {
			if err := run("", "/sbin/route", "-q", "-n", "add", "-inet", prefix, "-interface", name); err != nil {
				return err
			}
		}
	}
	return nil
}
