package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const serviceName = "org.csq-mac.vpn.connection.v1"
const (
	loadItem = iota
	saveItem
	forgetItem
)

type profile struct{ Link, Token string }
type keyRequest struct {
	Op    int
	Value profile
}
type keyReply struct {
	Value   profile
	Failure string
}

func parseServer(link string) (conn, bool) {
	c, e := parseLink(link)
	port, pe := strconv.ParseUint(c.Port, 10, 16)
	return c, e == nil && c.Line == "2.5" && pe == nil && port > 0 && !strings.ContainsAny(c.Host+c.Password, "\x00\r\n")
}

func profileItem(service string, req keyRequest) (profile, error) {
	var p profile
	data, err := json.Marshal(req.Value)
	if err != nil {
		return p, err
	}
	b, err := keyItem(service, req.Op, data)
	if err != nil || len(b) == 0 {
		return p, err
	}
	if json.Unmarshal(b, &p) != nil {
		return profile{}, errors.New("unreadable Keychain profile")
	}
	return p, nil
}

// An unprivileged copy accesses the login keychain. Only a root-created
// private socket may receive the response. Never emit secrets on stdout.
func keyHelper() error {
	if os.Geteuid() == 0 || !privilegedPeer(3) {
		return errors.New("invalid Keychain session")
	}
	f := os.NewFile(3, "keychain")
	defer f.Close()
	var req keyRequest
	if json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&req) != nil {
		return errors.New("invalid Keychain request")
	}
	p, err := profileItem(serviceName, req)
	reply := keyReply{Value: p}
	if err != nil {
		reply.Failure = err.Error()
	}
	return json.NewEncoder(f).Encode(reply)
}

func exchangeKey(exe string, cred *syscall.SysProcAttr, req keyRequest) (profile, error) {
	var empty profile
	u, err := user.LookupId(strconv.Itoa(int(cred.Credential.Uid)))
	if err != nil {
		return empty, err
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return empty, err
	}
	syscall.CloseOnExec(pair[0])
	syscall.CloseOnExec(pair[1])
	parent := os.NewFile(uintptr(pair[0]), "parent")
	defer parent.Close()
	child := os.NewFile(uintptr(pair[1]), "child")
	defer child.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "_keychain")
	cmd.SysProcAttr = cred
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "PATH=/usr/bin:/bin"}
	cmd.ExtraFiles = []*os.File{child}
	if err = cmd.Start(); err != nil {
		return empty, err
	}
	child.Close()
	if err = json.NewEncoder(parent).Encode(req); err != nil {
		cancel()
		cmd.Wait()
		return empty, err
	}
	var reply keyReply
	err = json.NewDecoder(io.LimitReader(parent, 256<<10)).Decode(&reply)
	if exit := cmd.Wait(); exit != nil {
		return empty, exit
	}
	if err != nil {
		return empty, errors.New("Keychain helper unavailable")
	}
	if reply.Failure != "" {
		return empty, errors.New(reply.Failure)
	}
	return reply.Value, nil
}

func credentials(p profile, manual bool, read func(string) (string, error), open func() error) (conn, vkToken, profile, error) {
	c, ok := parseServer(p.Link)
	if ok {
		fmt.Println("Using saved csqtt connection.")
	} else {
		for {
			link, err := read("Server link from your csqtt provider (csqtt://, hidden, or cancel): ")
			if err != nil {
				return conn{}, vkToken{}, profile{}, err
			}
			if strings.TrimSpace(link) == "cancel" {
				return conn{}, vkToken{}, profile{}, errors.New("connection cancelled")
			}
			if c, ok = parseServer(link); ok {
				p.Link = strings.TrimSpace(link)
				break
			}
			fmt.Println("Enter a sealed csqtt 2.5/2.6 server link.")
		}
	}
	if !manual && reToken.MatchString(p.Token) {
		fmt.Println("Using saved VK sign-in.")
		return c, vkToken{Token: p.Token}, p, nil
	}
	tok, err := signIn(os.Stdout, read, open, manual)
	p.Token = tok.Token
	return c, tok, p, err
}
