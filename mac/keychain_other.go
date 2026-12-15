//go:build !darwin || !cgo

package main

import "errors"

func privilegedPeer(int) bool { return false }
func keyItem(string, int, []byte) ([]byte, error) {
	return nil, errors.New("Keychain requires a native macOS build with cgo")
}
