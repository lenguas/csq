package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Same public authorization request as csq-socks. Never pass the response to open.
const vkURL = "https://oauth.vk.ru/authorize?client_id=7793118&scope=1073737727&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html&display=page&response_type=token&revoke=1&v=5.199"

func browserCommand(ctx context.Context, uid uint32, privileged bool) *exec.Cmd {
	if uid == 0 {
		return nil
	}
	if !privileged {
		return exec.CommandContext(ctx, "/usr/bin/open", vkURL)
	}
	// asuser selects the GUI session. sudo drops root before calling Launch Services.
	id := strconv.FormatUint(uint64(uid), 10)
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "asuser", id, "/usr/bin/sudo", "-n", "-H", "-u", "#"+id, "--", "/usr/bin/open", vkURL)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	return cmd
}

func openVK(uid uint32) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := browserCommand(ctx, uid, os.Geteuid() == 0)
	if cmd == nil {
		return errors.New("use a regular Mac account")
	}
	return cmd.Run()
}

func showVK(out io.Writer, open func() error) {
	fmt.Fprintln(out, "VK requests broad account access for VK Calls. Review permissions before approving.")
	if open() != nil {
		fmt.Fprintln(out, "Could not open the browser. Open this address manually:")
	} else {
		fmt.Fprintln(out, "Opening VK in your default browser. If no tab appears, use:")
	}
	io.WriteString(out, vkURL+"\n")
}

var errIntermediate = errors.New("VK returned an intermediate sign-in")

func readVK(value string) (vkToken, error) {
	raw := strings.TrimSpace(value)
	if reToken.MatchString(raw) {
		return vkToken{Token: raw}, nil
	}
	invalid := errors.New("Expected the final https://oauth.vk.ru/blank.html address with access_token, or a VK token.")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Host, "oauth.vk.ru") || u.Path != "/blank.html" {
		return vkToken{}, invalid
	}
	q, err := url.ParseQuery(u.EscapedFragment())
	if strings.Contains(u.Fragment, "silent_token") && len(q["access_token"]) == 0 {
		return vkToken{}, errIntermediate
	}
	if err != nil || len(q["access_token"]) != 1 || !reToken.MatchString(q.Get("access_token")) {
		return vkToken{}, invalid
	}
	if len(q["expires_in"]) != 1 || q.Get("expires_in") != "0" {
		return vkToken{}, errors.New("The redirect must include expires_in=0. Reopen VK to sign in again.")
	}
	return vkToken{Token: q.Get("access_token")}, nil
}

func signIn(out io.Writer, read func(string) (string, error), open func() error, manual bool) (vkToken, error) {
	if !manual {
		showVK(out, open)
	}
	fmt.Fprintln(out, "Sign in to VK. Paste the final address containing #access_token= here only. Never share it.")
	fmt.Fprintln(out, "Type open to reopen VK or cancel to quit.")
	retried := false
	for {
		raw, e := read("VK redirect URL or token (hidden): ")
		if e != nil {
			return vkToken{}, e
		}
		switch strings.TrimSpace(raw) {
		case "cancel":
			return vkToken{}, errors.New("sign-in cancelled")
		case "open":
			showVK(out, open)
			continue
		}
		tok, e := readVK(raw)
		if e == nil {
			return tok, nil
		}
		fmt.Fprintln(out, e)
		if errors.Is(e, errIntermediate) {
			if !manual && !retried {
				retried = true
				showVK(out, open)
			} else {
				fmt.Fprintln(out, "Type open to try again in the same browser.")
			}
		}
	}
}
