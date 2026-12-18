//go:build !darwin

package main

import "time"

func sleepTotal() (time.Duration, bool) { return 0, false }
