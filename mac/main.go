package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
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

const usage = `csq-mac for Apple Silicon
  ./csq-mac                    Enter or replace the saved link and VK sign-in
  sudo ./csq-mac check         Check engine startup and temporary utun
  sudo ./csq-mac tun           Connect and print startup diagnostics
  sudo ./csq-mac tun --diagnose  Disconnect if checks see no incoming IPv4 packets
  sudo ./csq-mac tun --manual  Paste an existing VK token without opening a browser
  sudo ./csq-mac status        Show active tunnel settings
  sudo ./csq-mac down          Request a clean disconnect
  sudo ./csq-mac cleanup       Remove a leftover DNS entry after an interrupted run
  ./csq-mac login              Open VK authorization only, without saving anything

Keep tun running. Press Ctrl-C to disconnect. No kill switch.`

func run() error {
	if len(os.Args) == 1 {
		if os.Geteuid() == 0 {
			return errors.New("run ./csq-mac without sudo to save credentials")
		}
		_, _, p, err := credentials(profile{}, false, secret, func() error { return openVK(uint32(os.Getuid())) })
		if err != nil {
			return err
		}
		if _, err = profileItem(serviceName, keyRequest{Op: saveItem, Value: p}); err != nil {
			return err
		}
		fmt.Println("Saved connection and VK sign-in in your Mac Keychain. Run Start.command to connect.")
		return nil
	}
	mode := os.Args[1]
	manual := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--manual"
	strictChecks := mode == "tun" && len(os.Args) == 3 && os.Args[2] == "--diagnose"
	if !manual && !strictChecks && len(os.Args) != 2 {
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
			return errors.New("run ./csq-mac login without sudo")
		}
		showVK(os.Stdout, func() error { return openVK(uint32(os.Getuid())) })
		return nil
	case "check", "tun", "cleanup", "status", "down":
	default:
		return errors.New(usage)
	}
	if os.Geteuid() != 0 {
		return errors.New("run this command with sudo")
	}
	if mode == "status" || mode == "down" {
		msg, e := control(controlPath, mode)
		if e == nil {
			fmt.Println(msg)
		}
		return e
	}
	// Serialize changes to our transient resolver key.
	lock, e := os.OpenFile("/var/run/csq-mac.lock", os.O_CREATE|os.O_RDWR, 0600)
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
	out, e := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if e != nil {
		return e
	}
	m := regexp.MustCompile(`(?m)^\s*interface:\s*(en[0-9]+)\s*$`).FindSubmatch(out)
	if m == nil {
		return errors.New("expected a Wi-Fi or Ethernet default route (enN). Disconnect other VPNs first")
	}
	iface := string(m[1])
	physicalGateway := gateway(string(out))
	exe, e := os.Executable()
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
	saved, loadErr := exchangeKey(exe, cred, keyRequest{Op: loadItem})
	if loadErr != nil {
		fmt.Println("Keychain unavailable. Using session-only credentials.", loadErr)
	}
	c, tok, next, e := credentials(saved, manual, secret, func() error { return openVK(uint32(uid)) })
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	var salt [8]byte
	rand.Read(salt[:])
	cmd := exec.Command(engine, "--peer", net.JoinHostPort(c.Host, c.Port), "--vk-hash-mode", "auto_js", "--vk-auth-mode", "auto_js", "-n", "10", "--listen", "127.0.0.1:0", "--gen", strconv.FormatInt(time.Now().UnixMilli(), 10), "--salt", fmt.Sprintf("%x", salt))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred.Credential, Setpgid: true}
	cmd.Dir = "/"
	cmd.Env = []string{"CSQ_INTERFACE=" + iface, "CSQTT_PASSWORD=" + c.Password, "PATH=/usr/bin:/bin"}
	var stats engineStats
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
	go func() { cmd.Wait(); writer.Close(); close(exited) }()
	defer stopEngine(input, exited, cmd.Process.Kill, 5*time.Second)
	ready := make(chan session, 1)
	failed := make(chan error, 1)
	go monitorEngine(reader, ready, failed, &stats)
	if _, e = io.WriteString(input, tok.bootLine()); e != nil {
		return e
	}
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
	}
	if loadErr == nil && next != saved {
		if _, err := exchangeKey(exe, cred, keyRequest{Op: saveItem, Value: next}); err != nil {
			fmt.Println("Could not save this connection in Keychain.", err)
		} else {
			fmt.Println("Saved connection and VK sign-in in your Mac Keychain.")
		}
	}
	dev, e := openTunnel()
	if e != nil {
		return e
	}
	defer dev.Close()
	udp, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.port})
	if e != nil {
		return e
	}
	defer udp.Close()
	udp.SetReadBuffer(1 << 20)
	udp.SetWriteBuffer(1 << 20)
	release, hosts := prepareRelays(ctx, cmd.Process.Pid, iface, physicalGateway)
	defer release()
	{
		fmt.Println("Testing the relay before changing routes…")
		ok := probeEngine(ctx, udp, s)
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
	errorsCh := make(chan error, 2)
	tx, rx := &countedWriter{Writer: udp}, &countedWriter{Writer: dev}

	cleanup, e := configure(command, dev.Name(), s)
	if e != nil {
		return e
	}
	defer cleanup()
	{
		checkRelayPaths(ctx, iface, hosts)
		ok := probeEngine(ctx, udp, s)
		fmt.Printf("After routes, DNS response via engine: %t\n", ok)
		stats.report()
		if ctx.Err() != nil {
			return nil
		}
	}
	go func() { errorsCh <- forward(tx, dev, true) }()
	go func() { errorsCh <- forward(rx, udp, false) }()
	var onFailure chan<- error
	if strictChecks {
		onFailure = errorsCh
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	summary := fmt.Sprintf("Routes installed on %s via %s, DNS %s. Connectivity unverified.", dev.Name(), iface, s.dns)
	closeControl, e := serveControl(controlPath, summary, stop)
	if e != nil {
		return e
	}
	defer closeControl()
	fmt.Println("Routes installed on", dev.Name(), "with DNS", s.dns, "— checking connectivity. Ctrl-C disconnects.")
	go diagnose(probeCtx, dev.Name(), s, tx, rx, &stats, onFailure)
	select {
	case <-ctx.Done():
		return nil
	case e := <-failed:
		return e
	case e := <-errorsCh:
		return e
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
	reason := errors.New("engine stopped")
	for scanner.Scan() {
		line := scanner.Text()
		stats.observe(line)
		if strings.Contains(line, "[ФАТАЛ]") {
			switch {
			case strings.Contains(line, "API 5:"):
				reason = errors.New("VK rejected this token. Run ./csq-mac without sudo to enter fresh credentials")
			case strings.Contains(line, "API 14:"):
				reason = errors.New("VK requested a CAPTCHA. Sign in at vk.com in your browser and retry later")
			case strings.Contains(line, "API 17:"):
				reason = errors.New("VK requested account verification. Complete it at vk.com before reconnecting")
			default:
				reason = errors.New("engine failed during setup. Check your server link and network")
			}
			break
		}
		if strings.Contains(line, "FATAL_AUTH") {
			reason = errors.New("authentication failed")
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
	failed <- reason
	io.Copy(io.Discard, r)
}
