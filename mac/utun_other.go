//go:build !darwin

package main

import (
	"errors"
	"os"
)

func openTunnel() (*os.File, error) { return nil, errors.New("utun requires macOS") }
