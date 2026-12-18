package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const exampleToken = "vk1.a.example-example-example"
const finalURL = "https://oauth.vk.ru/blank.html#access_token=" + exampleToken + "&expires_in=0&user_id=123"

func TestBrowserCommand(t *testing.T) {
	ctx := context.Background()
	if browserCommand(ctx, 0, true) != nil {
		t.Fatal("root browser")
	}
	for _, priv := range []bool{false, true} {
		args := browserCommand(ctx, 501, priv).Args
		want := []string{"/usr/bin/open", vkURL}
		if priv {
			want = append([]string{"/bin/launchctl", "asuser", "501", "/usr/bin/sudo", "-n", "-H", "-u", "#501", "--"}, want...)
		}
		if !slices.Equal(args, want) {
			t.Fatal(args)
		}
	}
}
func TestSignIn(t *testing.T) {
	silent := "https://oauth.vk.ru/blank.html#payload=%7B%22type%22%3A%22silent_token%22%7D"
	for _, tc := range []struct {
		name   string
		inputs []string
		manual bool
		opens  int
		cancel bool
	}{
		{"automatic", []string{finalURL}, false, 1, false},
		{"intermediate", []string{silent, silent, finalURL}, false, 2, false},
		{"existing", []string{exampleToken}, true, 0, false},
		{"manualOpen", []string{"open", finalURL}, true, 1, false},
		{"retry", []string{"invalid", "https://other.invalid/#access_token=" + exampleToken, finalURL}, false, 1, false},
		{"cancel", []string{"cancel"}, false, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			n := 0
			tok, e := signIn(&out, func(string) (string, error) {
				if len(tc.inputs) == 0 {
					return "", io.EOF
				}
				v := tc.inputs[0]
				tc.inputs = tc.inputs[1:]
				return v, nil
			}, func() error { n++; return errors.New("no browser") }, tc.manual)
			if (e != nil) != tc.cancel || !tc.cancel && tok.Token != exampleToken || n != tc.opens || len(tc.inputs) != 0 {
				t.Fatal("unexpected sign-in result", n, e)
			}
			if strings.Contains(out.String(), exampleToken) || n > 0 && !strings.Contains(out.String(), vkURL) {
				t.Fatal("unsafe or missing fallback")
			}
		})
	}
}
func TestInvalidRedirect(t *testing.T) {
	for _, s := range []string{strings.Replace(finalURL, "https:", "http:", 1), strings.Replace(finalURL, "oauth.vk.ru", "oauth.vk.ru.example.com", 1), finalURL + "&expires_in=0", finalURL + "&access_token=" + exampleToken, strings.Replace(finalURL, "expires_in=0", "expires_in=x", 1), vkURL} {
		if _, e := readVK(s); e == nil {
			t.Fatal("accepted invalid redirect")
		}
	}
}
func TestHiddenLine(t *testing.T) {
	long := strings.Repeat("x", 8192)
	v, e := hiddenLine(strings.NewReader("oops\x15" + long + "q\x7f\r"))
	if e != nil || v != long {
		t.Fatal("long paste")
	}
	if _, e = hiddenLine(strings.NewReader("secret\x03")); e == nil {
		t.Fatal("cancel")
	}
}
func TestControl(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "s")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	closeSocket, e := serveControl(path, func() string { return "utun5" }, stop)
	if e != nil {
		t.Fatal(e)
	}
	defer closeSocket()
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("socket permissions")
	}
	if got, e := control(path, "status"); e != nil || got != "utun5" {
		t.Fatal(got, e)
	}
	if _, e := control(path, "down"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("did not stop")
	}
	closeSocket()
	if got, e := control(path, "status"); e != nil || !strings.Contains(got, "No active") {
		t.Fatal(got, e)
	}
}

func TestGracefulStop(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		exited := make(chan struct{})
		r, w := io.Pipe()
		killed := false
		go func() {
			defer r.Close()
			msg := make([]byte, 5)
			_, err := io.ReadFull(r, msg)
			if err != nil || string(msg) != "STOP\n" {
				t.Error("expected STOP")
			}
			if !timeout {
				close(exited)
			}
		}()
		wait := time.Second
		if timeout {
			wait = time.Millisecond
		}
		stopEngine(w, exited, func() error { killed = true; close(exited); return nil }, wait)
		w.Close()
		if killed != timeout {
			t.Fatal("unexpected termination")
		}
	}
}
func TestVKErrorHints(t *testing.T) {
	for code, hint := range map[string]string{"5": "rejected", "14": "CAPTCHA", "17": "verification"} {
		failed := make(chan error, 1)
		monitor(strings.NewReader("[ФАТАЛ] VK API "+code+": "+exampleToken+"\n"), make(chan session, 1), failed)
		msg := (<-failed).Error()
		if !strings.Contains(msg, hint) || strings.Contains(msg, exampleToken) {
			t.Fatal("missing or unsafe error")
		}
	}
}
