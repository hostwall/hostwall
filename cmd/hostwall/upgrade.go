package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/update"
	"github.com/hostwall/hostwall/internal/version"
)

// runningInfo returns the version and start time of the server that last
// started with this data directory.
func runningInfo(ctx context.Context, db *storage.DB) (string, time.Time) {
	v, _ := db.Setting(ctx, storage.KeyRunning)
	ver, ts, _ := strings.Cut(v, " ")
	t, _ := time.Parse(time.RFC3339, ts)
	return ver, t
}

// cmdRunning is a hidden helper for `upgrade`: it prints the running
// server's version and start time. It runs as a separate process so it can
// drop root privileges before opening the database.
func cmdRunning(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("internal-running", &c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	beat, _ := db.Setting(ctx, storage.KeyHeartbeat)
	ver, since := runningInfo(ctx, db)
	fmt.Fprintf(stdout, "%s %s %s\n", ver, since.UTC().Format(time.RFC3339), beat)
	return nil
}

func cmdUpgrade(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("upgrade", &c)
	check := fs.Bool("check", false, "only check whether a new version is available")
	want := fs.String("version", "", "install this version instead of the latest (e.g. v1.0.1)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	force := fs.Bool("force", false, "install even if the version is not newer (or this is a development build)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	client, err := update.NewClient()
	if err != nil {
		return err
	}
	rel, err := client.Latest(ctx, *want)
	if err != nil {
		return err
	}
	cur := version.Version
	fmt.Fprintf(stdout, "Installed: %s\nAvailable: %s\n", cur, rel.Tag)
	newer := cur != "dev" && update.Compare(rel.Tag, cur) > 0
	if *check {
		switch {
		case cur == "dev":
			fmt.Fprintln(stdout, "This is a development build; upgrade with --force to switch to the release.")
		case newer:
			fmt.Fprintf(stdout, "A new version is available: run `sudo hostwall upgrade`. Notes: %s\n", rel.URL)
		default:
			fmt.Fprintln(stdout, "You're up to date.")
		}
		return nil
	}
	if !newer && !*force {
		if cur == "dev" {
			return errors.New("this is a development build; use --force to replace it with the release")
		}
		fmt.Fprintln(stdout, "You're up to date.")
		return nil
	}
	if self, err := os.Executable(); err == nil && self == "/usr/bin/hostwall" {
		return fmt.Errorf("HostWall was installed from a .deb or .rpm package: upgrade it with your package manager, for example `sudo apt install ./hostwall_%s_linux_%s.deb` with the package from %s", strings.TrimPrefix(rel.Tag, "v"), runtime.GOARCH, rel.URL)
	}
	if !*yes && !confirm(stdout, fmt.Sprintf("Upgrade hostwall %s to %s?", cur, rel.Tag)) {
		return errors.New("cancelled")
	}

	fmt.Fprintf(stdout, "Downloading %s ...\n", client.ArchiveName(rel.Tag))
	bin, err := client.Download(ctx, rel)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "✔ Signature and checksum verified")

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	backup, err := update.Replace(ctx, exe, bin, rel.Tag)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✔ Installed %s (previous version kept as %s)\n", rel.Tag, backup)

	if handled, err := restartWindowsService(stdout); handled {
		return err
	}
	if !systemdManaged() {
		fmt.Fprintln(stdout, "Restart hostwall to start using the new version.")
		return nil
	}
	fmt.Fprintln(stdout, "Restarting the hostwall service ...")
	started := time.Now().Add(-time.Second)
	if err := exec.CommandContext(ctx, "systemctl", "restart", "hostwall").Run(); err == nil {
		if err = waitHealthy(ctx, exe, c, rel.Tag, started); err == nil {
			fmt.Fprintf(stdout, "✔ hostwall %s is running\n", rel.Tag)
			return nil
		}
		fmt.Fprintf(stdout, "✘ The new version didn't start correctly: %v\n", err)
	} else {
		fmt.Fprintf(stdout, "✘ Restart failed: %v\n", err)
	}

	fmt.Fprintln(stdout, "Rolling back ...")
	if err := update.Rollback(exe, backup); err != nil {
		return fmt.Errorf("rollback failed: %w (restore %s manually)", err, backup)
	}
	if err := exec.CommandContext(ctx, "systemctl", "restart", "hostwall").Run(); err != nil {
		return fmt.Errorf("rolled back, but restarting failed: %w; check `journalctl -u hostwall`", err)
	}
	return fmt.Errorf("upgrade failed; rolled back to %s. See `journalctl -u hostwall` for details", cur)
}

func confirm(stdout io.Writer, q string) bool {
	fmt.Fprintf(stdout, "%s [y/N] ", q)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

func systemdManaged() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", "hostwall").Run() == nil
}

// waitHealthy waits until the restarted server reports the new version and a
// fresh heartbeat.
func waitHealthy(ctx context.Context, exe string, c common, tag string, started time.Time) error {
	deadline := time.Now().Add(45 * time.Second)
	last := "no response"
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		args := []string{"internal-running", "--config", c.config}
		if c.data != "" {
			args = append(args, "--data", c.data)
		}
		out, err := exec.CommandContext(ctx, exe, args...).Output()
		if err != nil {
			last = err.Error()
			continue
		}
		f := strings.Fields(string(out))
		if len(f) < 3 {
			continue
		}
		since, _ := time.Parse(time.RFC3339, f[1])
		beat, _ := time.Parse(time.RFC3339, f[2])
		if strings.TrimPrefix(f[0], "v") == strings.TrimPrefix(tag, "v") && since.After(started) && beat.After(started) {
			return nil
		}
		last = "running version " + f[0]
	}
	return fmt.Errorf("not healthy after 45 seconds (%s)", last)
}
