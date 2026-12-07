//go:build !windows

package main

import (
	"errors"
	"io"
)

func runningAsService() bool { return false }

func runService([]string) int { return 1 }

func cmdService([]string, io.Writer) error {
	return errors.New("hostwall service is for Windows; on Linux the install script sets up a systemd service")
}

func restartWindowsService(io.Writer) (bool, error) { return false, nil }
