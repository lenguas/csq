package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

func testProfile() profile {
	k := sha256.Sum256([]byte(seed))
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	iv := make([]byte, 12)
	blob := g.Seal(iv, iv, []byte("connect?host=example.org&peer=443&password=sample"), nil)
	return profile{"csqtt://" + base64.RawURLEncoding.EncodeToString(blob), exampleToken}
}
func TestRememberedCredentials(t *testing.T) {
	p := testProfile()
	read := func(string) (string, error) { t.Fatal("unexpected prompt"); return "", nil }
	open := func() error { t.Fatal("unexpected browser"); return nil }
	c, v, s, e := credentials(p, false, read, open)
	if e != nil || s != p || c.Host != "example.org" || v.Token != p.Token {
		t.Fatal("saved profile rejected")
	}
	_, _, s, e = credentials(p, true, func(string) (string, error) { return exampleToken + "x", nil }, open)
	if e != nil || s.Link != p.Link || s.Token != exampleToken+"x" {
		t.Fatal("manual refresh failed")
	}
}
func TestFirstConnection(t *testing.T) {
	p := testProfile()
	in := []string{p.Link, finalURL}
	n := 0
	_, _, s, e := credentials(profile{}, false, func(string) (string, error) { a := in[0]; in = in[1:]; return a, nil }, func() error { n++; return nil })
	if e != nil || s != p || n != 1 || len(in) > 0 {
		t.Fatal("first connection failed")
	}
}
func TestMacKeychainRestart(t *testing.T) {
	if os.Getenv("CSQ_TEST_KEYCHAIN") != "1" {
		t.Skip("opt in with CSQ_TEST_KEYCHAIN=1 for local Keychain test")
	}
	p := testProfile()
	id := os.Getenv("CSQ_TEST_PROFILE_ID")
	if id != "" {
		v, err := profileItem(serviceName+".test."+id, keyRequest{Op: loadItem})
		if err != nil || v != p {
			t.Fatal("restart failed", err)
		}
		return
	}
	id = fmt.Sprint(time.Now().UnixNano())
	service := serviceName + ".test." + id
	defer func() {
		if _, e := profileItem(service, keyRequest{Op: forgetItem}); e != nil {
			t.Error(e)
		}
	}()
	for _, v := range []profile{{"dummy", "dummy"}, p} {
		if _, e := profileItem(service, keyRequest{Op: saveItem, Value: v}); e != nil {
			t.Fatal(e)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMacKeychainRestart$")
	cmd.Env = append(os.Environ(), "CSQ_TEST_PROFILE_ID="+id)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("read in second process: %v %s", e, out)
	}
	if _, e := profileItem(service, keyRequest{Op: forgetItem}); e != nil {
		t.Fatal(e)
	}
	if got, e := profileItem(service, keyRequest{Op: loadItem}); e != nil || got != (profile{}) {
		t.Fatal("cleanup failed", e)
	}
}
