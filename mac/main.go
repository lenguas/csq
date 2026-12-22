package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// Read long redirects without the terminal's canonical line-length limit.
func secret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	state, e := term.MakeRaw(fd)
	if e != nil {
		return "", e
	}
	defer func() { term.Restore(fd, state); fmt.Println() }()
	fmt.Print(prompt)
	return hiddenLine(os.Stdin)
}
func hiddenLine(r io.Reader) (string, error) {
	var c [1]byte
	var buf []byte
	for {
		if _, e := io.ReadFull(r, c[:]); e != nil {
			return "", e
		}
		switch c[0] {
		case 3, 4:
			return "", errors.New("input cancelled")
		case '\n', '\r':
			return string(buf), nil
		case 8, 127:
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
		case 21:
			buf = buf[:0]
		default:
			if c[0] >= 32 {
				if len(buf) >= 65536 {
					return "", errors.New("input too long")
				}
				buf = append(buf, c[0])
			}
		}
	}
}

const lockPath = "/var/run/csq-mac.lock"
const usage = `csq-socks for Apple Silicon (use ./csq-socks inside mac/rebuilt)
  csq-socks                    Enter or replace the saved link and VK sign-in
  csq-socks check              Check engine startup and temporary utun
  csq-socks tun                Connect in background with automatic recovery
  csq-socks tun --debug        Connect and keep a private rotating debug log
  csq-socks logs               Print the latest 200 debug lines
  csq-socks tun --foreground   Keep running in Terminal until Ctrl-C
  csq-socks tun --diagnose     Run in foreground and stop if no IPv4 replies arrive
  csq-socks tun --manual       Paste an existing VK token without opening a browser
  csq-socks status             Show active tunnel settings
  csq-socks down               Request a clean disconnect
  csq-socks cleanup            Remove a leftover DNS entry after an interrupted run
  csq-socks login              Open VK authorization only, without saving anything

Network commands request sudo when needed. No kill switch.`

// Resolve a user-local csq-socks symlink before locating the sibling engine.
func executablePath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func run() error {
	if len(os.Args) == 1 {
		if os.Geteuid() == 0 {
			return errors.New("run csq-socks without sudo to save credentials")
		}
		_, _, p, err := credentials(profile{}, false, secret, func() error { return openVK(uint32(os.Getuid())) })
		if err != nil {
			return err
		}
		if _, err = profileItem(serviceName, keyRequest{Op: saveItem, Value: p}); err != nil {
			return err
		}
		fmt.Println("Saved connection and VK sign-in in your Mac Keychain. Run csq-socks tun or open Start.command to connect.")
		return nil
	}
	mode := os.Args[1]
	manual := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--manual"
	strictChecks := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--diagnose"
	worker := mode == "_worker"
	foreground := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--foreground"
	debug := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--debug"
	if !debug && !foreground && !manual && !strictChecks && len(os.Args) != 2 {
		return errors.New(usage)
	}
	switch mode {
	case "_keychain":
		return keyHelper()
	case "help", "--help", "-h":
		fmt.Println(usage)
		return nil
	case "login":
		if os.Geteuid() == 0 {
			return errors.New("run csq-socks login without sudo")
		}
		showVK(os.Stdout, func() error { return openVK(uint32(os.Getuid())) })
		return nil
	case "_worker":
		if os.Geteuid() != 0 {
			return errors.New("invalid worker")
		}
	case "check", "tun", "logs", "cleanup", "status", "down":
	default:
		return errors.New(usage)
	}
	if os.Geteuid() != 0 {
		exe, err := executablePath()
		if err != nil {
			return err
		}
		return syscall.Exec("/usr/bin/sudo", append([]string{"sudo", "--", exe}, os.Args[1:]...), os.Environ())
	}
	if mode == "logs" {
		if _, err := os.Stat(debugPath); os.IsNotExist(err) {
			return errors.New("no debug log yet. Start with csq-socks tun --debug")
		}
		return syscall.Exec("/usr/bin/tail", []string{"tail", "-n", "200", debugPath}, os.Environ())
	}
	if mode == "status" || mode == "down" {
		msg, e := control(controlPath, mode)
		if e == nil {
			fmt.Println(msg)
		}
		return e
	}
	// Serialize changes to our transient resolver key.
	var lock *os.File
	var e error
	if worker {
		lock, e = workerFiles(lockPath)
	} else {
		lock, e = os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	}
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("another session is active or lock unavailable")
	}
	if mode == "cleanup" {
		return removeDNS()
	}
	initial, e := readPath(context.Background())
	if e != nil {
		return e
	}
	iface := initial.iface
	exe, e := executablePath()
	if e != nil {
		return e
	}
	engine := filepath.Join(filepath.Dir(exe), "client-2.5.3")
	info, e := os.Stat(engine)
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return errors.New("missing executable engine")
	}
	uid, e := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if e != nil || uid == 0 {
		return errors.New("use sudo from a regular account")
	}
	gid, e := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
	if e != nil {
		return e
	}
	cred := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	if mode == "check" {
		// With no peer the engine must reach its own argument check before any networking.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		probe := exec.CommandContext(ctx, engine)
		probe.SysProcAttr = cred
		probe.Dir = "/"
		probe.Env = []string{"CSQ_INTERFACE=" + iface}
		output, err := probe.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "Нужны -peer") {
			return fmt.Errorf("engine self-check failed (%v): %s", err, output)
		}
		dev, e := openTunnel()
		if e != nil {
			return e
		}
		defer dev.Close()
		fmt.Println("Engine started. Default interface", iface, "temporary tunnel", dev.Name())
		return nil
	}
	var cfg startup
	var c conn
	var tok vkToken
	if worker {
		if json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&cfg) != nil {
			return errors.New("missing startup credentials")
		}
		os.Stdin.Close()
		var ok bool
		c, ok = parseServer(cfg.Profile.Link)
		if !ok || !reToken.MatchString(cfg.Profile.Token) {
			return errors.New("invalid startup credentials")
		}
		tok = vkToken{Token: cfg.Profile.Token, UserID: cfg.UserID}
	} else {
		saved, loadErr := exchangeKey(exe, cred, keyRequest{Op: loadItem})
		if loadErr != nil {
			fmt.Println("Keychain unavailable. Using session-only credentials.", loadErr)
		}
		c, tok, cfg.Profile, e = credentials(saved, manual, secret, func() error { return openVK(uint32(uid)) })
		if e != nil {
			return e
		}
		cfg.Save = loadErr == nil && cfg.Profile != saved
		cfg.UserID = tok.UserID
		cfg.Debug = debug
		if !foreground && !strictChecks {
			child := exec.Command(exe, "_worker")
			child.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SUDO_UID=" + strconv.FormatUint(uid, 10), "SUDO_GID=" + strconv.FormatUint(gid, 10)}
			return background(child, lock, cfg, os.Stdout)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	var r recovery
	if cfg.Debug {
		r.log, e = openDebug(debugPath, debugLimit)
		if e != nil {
			return fmt.Errorf("cannot open debug log: %w", e)
		}
		defer r.log.close()
		r.log.event("session start pid=%d", os.Getpid())
		defer r.log.event("session closed")
		fmt.Println("Debug logging enabled:", debugPath, "— read with csq-socks logs")
	}
	r.status.Store("CSQ connecting")
	closeControl, e := serveControl(controlPath, r.summary, func() { r.log.event("disconnect requested via down"); stop() })
	if e != nil {
		return e
	}
	defer closeControl()
	var lease tunnelLease
	defer lease.close()
	return r.supervise(ctx, strictChecks, func() error {
		path, err := readPath(ctx)
		if err != nil {
			r.log.event("physical path unavailable")
			return err
		}
		return r.connect(ctx, &lease, path, engine, exe, cred, &cfg, c, tok, worker, strictChecks)
	}, waitRetry)
}

func (r *recovery) connect(ctx context.Context, lease *tunnelLease, path physicalPath, engine, exe string, cred *syscall.SysProcAttr, cfg *startup, c conn, tok vkToken, worker, strictChecks bool) error {
	iface, physicalGateway := path.iface, path.gateway
	releaseBootstrap := func() {}
	if lease.dev != nil {
		name := lease.dev.Name()
		releaseBootstrap = bootstrapRoutes(path, name, command, bootstrapLookup(ctx, name), r.log)
		defer releaseBootstrap()
		if ctx.Err() != nil {
			return nil
		}
	}
	var salt [8]byte
	rand.Read(salt[:])
	cmd := exec.Command(engine, "--peer", net.JoinHostPort(c.Host, c.Port), "--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js", "-n", "10", "--listen", "127.0.0.1:0", "--gen", strconv.FormatInt(time.Now().UnixMilli(), 10), "--salt", fmt.Sprintf("%x", salt))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred.Credential, Setpgid: true}
	cmd.Dir = "/"
	cmd.Env = []string{"CSQ_INTERFACE=" + iface, "CSQTT_PASSWORD=" + c.Password, "PATH=/usr/bin:/bin"}
	stats := engineStats{log: r.log}
	r.log.event("engine launching interface=%s gateway_present=%t", iface, path.gateway != "")
	cmd.Env = append(cmd.Env, "CSQTT_EVENTS=1")
	input, e := cmd.StdinPipe()
	if e != nil {
		return e
	}
	defer input.Close()
	reader, writer := io.Pipe()
	defer reader.Close()
	cmd.Stdout = writer
	cmd.Stderr = writer
	if e = cmd.Start(); e != nil {
		return e
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		r.log.event("engine exit code=%d", cmd.ProcessState.ExitCode())
		writer.Close()
		close(exited)
	}()
	defer func() {
		r.log.event("stopping engine")
		stopEngine(input, exited, cmd.Process.Kill, 5*time.Second)
	}()
	ready := make(chan session, 1)
	failed := make(chan error, 1)
	go monitorEngine(reader, ready, failed, &stats)
	if _, e = io.WriteString(input, tok.bootLine()); e != nil {
		return e
	}
	r.log.event("waiting for engine handshake")
	fmt.Println("Connecting via", iface, "…")
	var s session
	select {
	case <-ctx.Done():
		return nil
	case e := <-failed:
		return e
	case <-time.After(2 * time.Minute):
		return errors.New("connection timed out")
	case s = <-ready:
		r.log.event("engine ready")
	}
	if cfg.Save {
		cfg.Save = false
		if _, err := exchangeKey(exe, cred, keyRequest{Op: saveItem, Value: cfg.Profile}); err != nil {
			fmt.Println("Could not save this connection in Keychain.", err)
		} else {
			fmt.Println("Saved connection and VK sign-in in your Mac Keychain.")
		}
	}
	udp, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.port})
	if e != nil {
		return e
	}
	defer udp.Close()
	udp.SetReadBuffer(1 << 20)
	udp.SetWriteBuffer(1 << 20)
	pins := newRelayPins(iface, physicalGateway)
	pins.log = r.log
	defer pins.close()
	hosts := pins.refresh(ctx, cmd.Process.Pid)
	releaseBootstrap()
	fmt.Printf("Active UDP relay addresses %d, scoped routes %d via %s\n", len(hosts), len(pins.owned), iface)
	{
		fmt.Println("Testing the relay before changing routes…")
		ok := probeEngine(ctx, udp, s)
		r.log.event("relay DNS before route setup ok=%t", ok)
		fmt.Printf("Before routes, DNS response via engine: %t\n", ok)
		stats.report()
		if ctx.Err() != nil {
			return nil
		}
		select {
		case e := <-failed:
			return e
		default:
		}
	}
	r.log.event("configuring tunnel existing=%t invalid=%t", lease.dev != nil, lease.invalid)
	if e = lease.ensure(s); e != nil {
		r.log.event("tunnel configuration failed")
		return e
	}
	dev := lease.dev
	errorsCh := make(chan error, 3)
	tx, rx := &countedWriter{Writer: udp}, &countedWriter{Writer: dev}

	{
		verified := checkRelayPaths(ctx, iface, hosts)
		r.log.event("relay paths verified=%d total=%d", verified, len(hosts))
		ok := probeEngine(ctx, udp, s)
		r.log.event("relay DNS after route setup ok=%t", ok)
		fmt.Printf("After routes, DNS response via engine: %t\n", ok)
		stats.report()
		if ctx.Err() != nil {
			return nil
		}
	}
	stopPumps := lease.startPumps(udp, tx, rx, errorsCh)
	defer stopPumps()
	var onFailure chan<- error
	if strictChecks {
		onFailure = errorsCh
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.active(dev.Name(), path, s)
	fmt.Println("Routes installed on", dev.Name(), "with DNS", s.dns, "— checking connectivity.")
	if !worker {
		fmt.Println("Ctrl-C disconnects.")
	}
	var wake wakeCheck
	wake.observe(sleepTotal())
	const normalInterval = 10 * time.Second
	nextHealth := time.Now().Add(normalInterval)
	nextSample := time.Now().Add(probeInterval)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var healthCheck health
	var ticks int
	var routeWarning bool
	checked := make(chan struct{})
	go func() {
		diagnose(probeCtx, dev.Name(), s, tx, rx, &stats, onFailure)
		close(checked)
	}()
	for {
		select {
		case tick := <-ticker.C:
			if strictChecks {
				continue
			}
			slept := wake.observe(sleepTotal())
			if slept > 0 || wake.sent > 0 {
				if slept > 0 {
					r.log.event("wake detected sleep=%s", slept.Round(time.Second))
					r.status.Store("CSQ checking tunnel after wake")
				}
				send, healthy, err := wake.step(time.Now(), rx.packets.Load())
				if err != nil {
					r.log.event("wake probes unanswered; replacing engine")
					r.status.Store("CSQ restarting engine after wake")
					return err
				}
				if healthy {
					r.log.event("fresh return traffic after wake")
					healthCheck = health{tx: tx.packets.Load(), rx: rx.packets.Load(), warnings: stats.warnings.Load()}
					nextSample = tick.Add(probeInterval)
					nextHealth = time.Now().Add(normalInterval)
					if !routeWarning {
						r.status.Store(r.activeSummary(dev.Name(), path, s))
					}
				}
				if send {
					// Restart the tick after measuring the deadline to avoid an extra second of scheduling jitter.
					ticker.Reset(time.Second)
					r.log.event("wake DNS probe %d/3", wake.sent)
					if _, err := udp.Write(dnsPacket(s)); err != nil {
						return err
					}
					if wake.sent == 1 {
						pins.refresh(ctx, cmd.Process.Pid)
						routeWarning = repairRoutes(ctx, command, dev.Name()) != nil
						if routeWarning {
							r.report("CSQ route repair failed after wake. Check for another VPN.")
						}
					}
				}
				continue
			}
			probe := false
			now := time.Now()
			if !now.Before(nextSample) {
				nextSample = nextSample.Add(probeInterval)
				if !nextSample.After(now) {
					nextSample = now.Add(probeInterval)
				}
				dead := stats.unresponsive(now)
				wasProbing := healthCheck.missed > 0
				var problem error
				probe, problem = healthCheck.sample(tx.packets.Load(), rx.packets.Load(), dead)
				if problem != nil {
					r.log.event("health check failed missed=%d engine_unresponsive=%t reason=%s", healthCheck.missed, dead, debugReason(problem))
					return problem
				}
				if wasProbing && healthCheck.missed == 0 {
					r.log.event("return traffic resumed")
					if !routeWarning {
						r.status.Store(r.activeSummary(dev.Name(), path, s))
					}
				}

				if healthCheck.missed == 4 {
					r.log.event("waiting for individual relay recovery")
					r.status.Store("CSQ waiting for relay recovery")
				}
				if probe {
					if healthCheck.missed == 8 {
						r.log.event("verifying relay repair")
					} else {
						r.status.Store(fmt.Sprintf("CSQ checking for return traffic on %s (probe %d/3)", dev.Name(), healthCheck.missed))
						r.log.event("sending tunnel DNS probe %d/3", healthCheck.missed)
					}
					if _, err := udp.Write(dnsPacket(s)); err != nil {
						return err
					}
				}
			}
			periodic := false
			if !now.Before(nextHealth) {
				nextHealth = nextHealth.Add(normalInterval)
				if !nextHealth.After(now) {
					nextHealth = now.Add(normalInterval)
				}
				current, err := readPath(ctx)
				problem := healthCheck.pathChanged(err != nil || current != path)
				r.log.event("health tx_packets=%d rx_packets=%d workers=%s path_ok=%t interface_changed=%t address_changed=%t gateway_changed=%t missed=%d", tx.packets.Load(), rx.packets.Load(), stats.summary(), err == nil, current.iface != path.iface, current.address != path.address, current.gateway != path.gateway, healthCheck.missed)
				if problem != nil {
					r.log.event("health check failed reason=%s", debugReason(problem))
					return problem
				}
				ticks++
				periodic = ticks%3 == 0
				if periodic {
					if err := repairRoutes(ctx, command, dev.Name()); err != nil {
						r.log.event("IPv4 route check or repair failed")
						routeWarning = true
						r.report("CSQ route repair failed. Check for another VPN.")
					} else if routeWarning {
						r.log.event("IPv4 routes restored")
						routeWarning = false
						r.status.Store(r.activeSummary(dev.Name(), path, s))
					}
				}
			}
			if healthCheck.refreshDue(tick, stats.warnings.Load(), probe, periodic) {
				pins.refresh(ctx, cmd.Process.Pid)
			}
		case <-checked:
			checked = nil
			if worker && !r.detached && ctx.Err() == nil {
				if _, err := fmt.Fprintln(os.Stdout, started); err != nil {
					return err
				}
				r.log.event("startup diagnostics complete; continuing in background")
				r.detached = true
				os.Stdout.Close()
			}
		case <-ctx.Done():
			return nil
		case e := <-failed:
			return e
		case e := <-errorsCh:
			r.log.event("packet forwarding stopped reason=%s", debugReason(e))
			if !strictChecks {
				lease.invalid = true
			}
			return e
		}
	}
}

func stopEngine(input io.Writer, exited <-chan struct{}, kill func() error, wait time.Duration) {
	select {
	case <-exited:
		return
	default:
	}
	io.WriteString(input, "STOP\n")
	select {
	case <-exited:
		return
	case <-time.After(wait):
		kill()
		<-exited
	}
}

func monitor(r io.Reader, ready chan<- session, failed chan<- error) {
	monitorEngine(r, ready, failed, &engineStats{})
}
func monitorEngine(r io.Reader, ready chan<- session, failed chan<- error, stats *engineStats) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 65536), 1<<20)
	var s session
	sent := false
	var reason error = errors.New("engine stopped")
	for scanner.Scan() {
		line := scanner.Text()
		stats.observe(line)
		if strings.Contains(line, "FATAL_PROTOCOL") {
			reason = authFailure("server protocol mismatch")
			break
		}
		if strings.Contains(line, "FATAL_AUTH") {
			reason = authFailure("authentication failed")
			break
		}
		if strings.Contains(line, "[ФАТАЛ]") {
			stage, cause := setupDetails(line)
			stats.log.event("fatal setup stage=%s cause=%s", stage, cause)
			switch {
			case strings.Contains(line, "API 5:"):
				reason = authFailure("VK rejected this token. Run csq-socks without sudo to enter fresh credentials")
			case strings.Contains(line, "API 14:"):
				reason = authFailure("VK requested a CAPTCHA. Sign in at vk.com in your browser and retry later")
			case strings.Contains(line, "API 17:"):
				reason = authFailure("VK requested account verification. Complete it at vk.com before reconnecting")
			default:
				reason = errors.New("engine failed during setup. Check your server link and network")
			}
			break
		}
		old := s
		if s.observe(line) && !sent {
			ready <- s
			sent = true
		} else if sent && s != old {
			reason = errors.New("session changed, reconnect")
			break
		}
	}
	if scanner.Err() != nil {
		reason = errors.New("engine output error")
	}
	stats.log.event("engine monitor stopped reason=%s", debugReason(reason))
	failed <- reason
	io.Copy(io.Discard, r)
}
