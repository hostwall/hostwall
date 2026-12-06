package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Replace swaps the binary at exe for newBin after checking that newBin
// runs and reports the expected version. The old binary is kept next to it
// and its path returned for Rollback.
func Replace(ctx context.Context, exe string, newBin []byte, tag string) (string, error) {
	fi, err := os.Stat(exe)
	if err != nil {
		return "", err
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, newBin, fi.Mode().Perm()|0o100); err != nil {
		return "", fmt.Errorf("writing the new binary: %w (run with sudo?)", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, tmp, "version").Output()
	if err != nil || !strings.Contains(string(out), strings.TrimPrefix(tag, "v")) {
		os.Remove(tmp)
		if err == nil {
			err = fmt.Errorf("it reports %q", strings.TrimSpace(string(out)))
		}
		return "", fmt.Errorf("the downloaded binary doesn't run on this system: %v", err)
	}
	backup := exe + ".old"
	_ = os.Remove(backup)
	// Renaming a running executable is allowed on Linux, macOS and Windows.
	if err := os.Rename(exe, backup); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("moving the current binary aside: %w", err)
	}
	if err := os.Rename(tmp, exe); err != nil {
		if rerr := os.Rename(backup, exe); rerr != nil {
			return "", errors.Join(fmt.Errorf("installing the new binary: %w", err), fmt.Errorf("restoring the old binary: %w", rerr))
		}
		os.Remove(tmp)
		return "", fmt.Errorf("installing the new binary: %w", err)
	}
	return backup, nil
}

// Rollback restores the binary saved by Replace.
func Rollback(exe, backup string) error {
	failed := exe + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(exe, failed); err != nil {
		return err
	}
	if err := os.Rename(backup, exe); err != nil {
		_ = os.Rename(failed, exe)
		return err
	}
	return nil
}
