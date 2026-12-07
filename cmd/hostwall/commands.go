package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/server"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/version"
)

func defaultConfigPath() string { return config.DefaultConfigPath() }

// common holds the flags every command accepts.
type common struct {
	config string
	data   string
}

// parseInterleaved parses flags that may come before or after positional
// arguments ("site add example.com --upstream x") and returns the
// positional ones.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return pos, nil
}

func newFlags(name string, c *common) *flag.FlagSet {
	fs := flag.NewFlagSet("hostwall "+name, flag.ContinueOnError)
	fs.StringVar(&c.config, "config", defaultConfigPath(), "config file")
	fs.StringVar(&c.data, "data", "", "data directory (overrides server.data_dir)")
	return fs
}

func (c common) load() (*config.Config, error) {
	return server.LoadConfig(c.config, c.data)
}

func (c common) openDB() (*config.Config, *storage.DB, error) {
	cfg, err := c.load()
	if err != nil {
		return nil, nil, err
	}
	if _, err := os.Stat(filepath.Join(cfg.Server.DataDir, storage.FileName)); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, nil, fmt.Errorf("permission denied reading %s: run this command with sudo", cfg.Server.DataDir)
		}
		return nil, nil, fmt.Errorf("no HostWall database in %s (has hostwall run there yet? use --data to point elsewhere)", cfg.Server.DataDir)
	}
	if err := runAsDataOwner(cfg.Server.DataDir); err != nil {
		return nil, nil, err
	}
	db, err := storage.Open(cfg.Server.DataDir)
	return cfg, db, err
}

// ---------- run ----------

func cmdRun(args []string, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServer(ctx, args, stderr)
}

// runServer runs the proxy, WAF and dashboard until ctx ends: from a
// terminal, systemd or the Windows service manager.
func runServer(ctx context.Context, args []string, stderr io.Writer) error {
	var c common
	fs := newFlags("run", &c)
	debug := fs.Bool("debug", false, "verbose logging")
	if err := fs.Parse(args); err != nil {
		return err
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	log.Info("starting hostwall", "version", version.Version)
	return server.Run(ctx, server.Options{ConfigPath: c.config, DataDir: c.data, Version: version.Version, Log: log})
}

// ---------- validate ----------

func cmdValidate(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("validate", &c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	if cfg.Path == "" {
		fmt.Fprintf(stdout, "No config file at %s; hostwall will run with defaults.\n", c.config)
		return nil
	}
	fmt.Fprintf(stdout, "✔ %s is valid (%d site(s) in the file)\n", cfg.Path, len(cfg.Sites))
	return nil
}

// ---------- reload ----------

func cmdReload(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("reload", &c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return fmt.Errorf("config is invalid, nothing reloaded: %w", err)
	}
	_ = cfg
	_, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.BumpConfigVersion(context.Background()); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Reload requested. A running hostwall applies it within 2 seconds (no downtime).")
	return nil
}

// ---------- status ----------

func cmdStatus(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("status", &c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()

	beat, _ := db.Setting(ctx, storage.KeyHeartbeat)
	running := false
	if t, err := time.Parse(time.RFC3339, beat); err == nil && time.Since(t) < 30*time.Second {
		running = true
	}
	if running {
		ver, since := runningInfo(ctx, db)
		switch {
		case ver != "" && !since.IsZero():
			fmt.Fprintf(stdout, "● HostWall %s is running (up %s)\n", ver, time.Since(since).Round(time.Second))
		default:
			fmt.Fprintln(stdout, "● HostWall is running")
		}
	} else {
		fmt.Fprintln(stdout, "○ HostWall is not running (no heartbeat in the last 30 seconds)")
	}
	fmt.Fprintf(stdout, "  data: %s\n", cfg.Server.DataDir)
	if cfg.Path != "" {
		fmt.Fprintf(stdout, "  config: %s\n", cfg.Path)
	}
	if u, err := db.UserByEmail(ctx, server.AdminUser); err == nil && u.MustChange {
		fmt.Fprintf(stdout, "  dashboard: initial password not changed yet (see %s)\n",
			filepath.Join(cfg.Server.DataDir, server.InitialAdminFile))
	}

	sites, err := allSites(ctx, cfg, db)
	if err != nil {
		return err
	}
	since := time.Now().Add(-24 * time.Hour)
	stats, _ := db.StatsBySite(ctx, since)
	fmt.Fprintln(stdout)
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SITE\tMODE\tUPSTREAM\tSOURCE\tREQUESTS 24H\tBLOCKED\tMONITORED")
	for _, s := range sites {
		st := stats[s.Domain]
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%d\n", s.Domain, s.Mode, strings.Join(s.Upstream, ","), s.Source, st.Requests, st.Blocked, st.Monitored)
	}
	if len(sites) == 0 {
		fmt.Fprintln(tw, "(no sites yet: add one in the dashboard or with `hostwall site add`)")
	}
	return tw.Flush()
}

func allSites(ctx context.Context, cfg *config.Config, db *storage.DB) ([]config.Site, error) {
	sites, _, err := db.AllSites(ctx, cfg)
	return sites, err
}

// ---------- site ----------

const siteUsage = `Usage:
  hostwall site list
  hostwall site add <domain> --upstream <address> [--alias a.com,b.com] [--app wordpress|magento|...] [--mode monitor|block|off] [--paranoia 1-4] [--tls auto|off]
  hostwall site mode <domain> monitor|block|off
  hostwall site remove <domain>
`

func cmdSite(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, siteUsage)
		return nil
	}
	sub, args := args[0], args[1:]
	var c common
	fs := newFlags("site "+sub, &c)
	upstream := fs.String("upstream", "", "app address, e.g. localhost:3000 (comma-separate several)")
	alias := fs.String("alias", "", "extra hostnames, comma separated")
	mode := fs.String("mode", "", "monitor, block or off (default: defaults.mode)")
	paranoia := fs.Int("paranoia", 0, "OWASP CRS paranoia level 1-4")
	tlsMode := fs.String("tls", "", "auto or off")
	app := fs.String("app", "", "app rules: wordpress, magento, drupal, joomla, prestashop, opencart, laravel or nextcloud")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}

	cfg, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	sites, err := allSites(ctx, cfg, db)
	if err != nil {
		return err
	}
	find := func(domain string) (config.Site, bool) {
		domain = strings.ToLower(domain)
		for _, s := range sites {
			if s.Domain == domain {
				return s, true
			}
		}
		return config.Site{}, false
	}
	cliAudit := func(action, target, details string) {
		_ = db.AddAudit(ctx, storage.AuditEntry{Actor: "cli", Action: action, Target: target, Details: details})
	}
	save := func(s config.Site, replacing string) error {
		var all []config.Site
		for _, o := range sites {
			if o.Domain != replacing {
				all = append(all, o)
			}
		}
		all = append(all, s)
		if err := config.ValidateSites(cfg, all); err != nil {
			return err
		}
		if err := db.SaveSite(ctx, all[len(all)-1]); err != nil {
			return err
		}
		return db.BumpConfigVersion(ctx)
	}

	switch sub {
	case "list":
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "SITE\tALIASES\tUPSTREAM\tMODE\tPARANOIA\tTLS\tSOURCE")
		for _, s := range sites {
			src := s.Source
			if len(s.Overrides) > 0 {
				src += " (changed: " + strings.Join(s.Overrides, ",") + ")"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", s.Domain, strings.Join(s.Aliases, ","), strings.Join(s.Upstream, ","), s.Mode, s.Paranoia, s.TLS, src)
		}
		return tw.Flush()
	case "add":
		if len(pos) != 1 || *upstream == "" {
			fmt.Fprint(stdout, siteUsage)
			return errUsage
		}
		if _, ok := find(pos[0]); ok {
			return fmt.Errorf("site %s already exists", pos[0])
		}
		s := config.Site{Domain: pos[0], Upstream: splitList(*upstream), Aliases: splitList(*alias),
			Mode: *mode, Paranoia: *paranoia, TLS: *tlsMode, App: strings.ToLower(*app)}
		if err := save(s, ""); err != nil {
			return err
		}
		cliAudit("site.create", strings.ToLower(pos[0]), "app "+*upstream)
		fmt.Fprintf(stdout, "✔ Added %s → %s\n", strings.ToLower(pos[0]), *upstream)
	case "mode":
		if len(pos) != 2 {
			fmt.Fprint(stdout, siteUsage)
			return errUsage
		}
		s, ok := find(pos[0])
		if !ok {
			return fmt.Errorf("no site %s", pos[0])
		}
		if s.Source != config.SourceDashboard {
			// A config-file site: store the mode as a dashboard override.
			m := strings.ToLower(pos[1])
			if m != config.ModeMonitor && m != config.ModeBlock && m != config.ModeOff {
				return fmt.Errorf("mode must be monitor, block or off, not %q", pos[1])
			}
			o, err := db.SiteOverrides(ctx)
			if err != nil {
				return err
			}
			ov := o[s.Domain]
			ov.Mode = &m
			if err := db.SaveSiteOverride(ctx, s.Domain, ov); err != nil {
				return err
			}
			if err := db.BumpConfigVersion(ctx); err != nil {
				return err
			}
			cliAudit("site.update", s.Domain, fmt.Sprintf("mode %s → %s", s.Mode, m))
			fmt.Fprintf(stdout, "✔ %s is now in %s mode (overrides %s; reset it in the dashboard)\n", s.Domain, m, cfg.Path)
			return nil
		}
		old := s.Mode
		s.Mode = pos[1]
		if err := save(s, s.Domain); err != nil {
			return err
		}
		cliAudit("site.update", s.Domain, fmt.Sprintf("mode %s → %s", old, strings.ToLower(pos[1])))
		fmt.Fprintf(stdout, "✔ %s is now in %s mode\n", s.Domain, pos[1])
	case "remove":
		if len(pos) != 1 {
			fmt.Fprint(stdout, siteUsage)
			return errUsage
		}
		s, ok := find(pos[0])
		if !ok {
			return fmt.Errorf("no site %s", pos[0])
		}
		if s.Source != config.SourceDashboard {
			return fmt.Errorf("%s is defined in %s; remove it there", s.Domain, cfg.Path)
		}
		if err := db.DeleteSite(ctx, s.Domain); err != nil {
			return err
		}
		if err := db.BumpConfigVersion(ctx); err != nil {
			return err
		}
		cliAudit("site.delete", s.Domain, "")
		fmt.Fprintf(stdout, "✔ Removed %s\n", s.Domain)
	default:
		fmt.Fprint(stdout, siteUsage)
		return errUsage
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---------- logs ----------

func cmdLogs(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("logs", &c)
	follow := fs.Bool("follow", false, "keep printing new events")
	fs.BoolVar(follow, "f", false, "shorthand for --follow")
	site := fs.String("site", "", "only this site")
	action := fs.String("action", "", "blocked or monitored")
	n := fs.Int("n", 20, "number of recent events to show")
	_ = fs.Bool("attacks", true, "show security events (the only kind of log for now)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	events, err := db.Events(ctx, storage.EventFilter{Site: *site, Action: *action, Limit: *n})
	if err != nil {
		return err
	}
	var last int64
	for i := len(events) - 1; i >= 0; i-- {
		printEvent(stdout, events[i])
		last = events[i].ID
	}
	if len(events) == 0 && !*follow {
		fmt.Fprintln(stdout, "No security events yet.")
	}
	for *follow {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
		batch, err := db.Events(ctx, storage.EventFilter{Site: *site, Action: *action, Limit: 200})
		if err != nil {
			return err
		}
		for i := len(batch) - 1; i >= 0; i-- {
			if batch[i].ID > last {
				printEvent(stdout, batch[i])
				last = batch[i].ID
			}
		}
	}
	return nil
}

func printEvent(w io.Writer, e storage.Event) {
	action := strings.ToUpper(e.Action)
	uri := e.URI
	if len(uri) > 100 {
		uri = uri[:100] + "…"
	}
	fmt.Fprintf(w, "%s  %-9s  %-26s  %-15s  %s  %s %s  (score %d, id %d)\n",
		e.Time.Local().Format("2006-01-02 15:04:05"), action, e.Category, e.ClientIP, e.Site, e.Method, uri, e.Score, e.ID)
}

// ---------- backup / restore ----------

func cmdBackup(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("backup", &c)
	out := fs.String("out", "hostwall-backup-"+time.Now().Format("20060102-150405")+".tar.gz", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Create the output file first: openDB may switch from root to the
	// service user, who can't write to the caller's directory.
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(*out)
		}
	}()
	cfg, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	tmp, err := os.MkdirTemp("", "hostwall-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snapshot := filepath.Join(tmp, storage.FileName)
	if err := db.BackupTo(context.Background(), snapshot); err != nil {
		return fmt.Errorf("snapshot database: %w", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	add := func(src, name string) error {
		fi, err := os.Stat(src)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(name)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(tw, in)
		return err
	}
	if err := add(snapshot, "data/"+storage.FileName); err != nil {
		return err
	}
	for _, name := range []string{"dashboard.crt", "dashboard.key"} {
		if p := filepath.Join(cfg.Server.DataDir, name); fileExists(p) {
			if err := add(p, "data/"+name); err != nil {
				return err
			}
		}
	}
	certDir := filepath.Join(cfg.Server.DataDir, "certs")
	if fileExists(certDir) {
		err := filepath.WalkDir(certDir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(cfg.Server.DataDir, p)
			return add(p, "data/"+rel)
		})
		if err != nil {
			return err
		}
	}
	if cfg.Path != "" {
		if err := add(cfg.Path, "config/hostwall.yaml"); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	fmt.Fprintf(stdout, "✔ Backup written to %s\n  It contains certificate private keys: keep it safe.\n", *out)
	return nil
}

func cmdRestore(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("restore", &c)
	force := fs.Bool("force", false, "overwrite existing data")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fmt.Fprintln(stdout, "Usage: hostwall restore [--force] <backup.tar.gz>")
		return errUsage
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	dataDir := cfg.Server.DataDir
	if fileExists(filepath.Join(dataDir, storage.FileName)) && !*force {
		return fmt.Errorf("%s already has hostwall data; stop hostwall and use --force to overwrite it", dataDir)
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("not a hostwall backup: %w", err)
	}
	tr := tar.NewReader(gz)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	for _, stale := range []string{storage.FileName + "-wal", storage.FileName + "-shm"} {
		_ = os.Remove(filepath.Join(dataDir, stale))
	}
	restoredConfig := ""
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(hdr.Name)
		var dest string
		switch {
		case strings.HasPrefix(hdr.Name, "data/"):
			dest = filepath.Join(dataDir, strings.TrimPrefix(name, "data"+string(filepath.Separator)))
		case hdr.Name == "config/hostwall.yaml":
			dest = c.config
			if fileExists(dest) && !*force {
				dest = filepath.Join(dataDir, "hostwall.restored.yaml")
			}
			restoredConfig = dest
		default:
			continue
		}
		// Refuse paths that escape the target directory.
		if hdr.Name != "config/hostwall.yaml" {
			rel, err := filepath.Rel(dataDir, dest)
			if err != nil || strings.HasPrefix(rel, "..") {
				return fmt.Errorf("unsafe path in backup: %s", hdr.Name)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
				return err
			}
			out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, 4<<30)); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
	if err := chownToDataOwner(dataDir); err != nil {
		return fmt.Errorf("restored, but could not hand files to the owner of %s: %w", dataDir, err)
	}
	fmt.Fprintf(stdout, "✔ Restored data to %s\n", dataDir)
	if restoredConfig != "" {
		fmt.Fprintf(stdout, "✔ Restored config to %s\n", restoredConfig)
	}
	fmt.Fprintln(stdout, "Start hostwall with `hostwall run`.")
	return nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// ---------- admin ----------

func cmdAdmin(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "reset" {
		fmt.Fprintln(stdout, "Usage: hostwall admin reset [--yes]\n\nGives the dashboard \"admin\" account a new random password and turns its\n2FA off (for example after losing your password or phone). You choose a new\npassword at the next sign-in. Sites, rules and events are kept.")
		return errUsage
	}
	var c common
	fs := newFlags("admin reset", &c)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if !*yes {
		fmt.Fprint(stdout, "This resets the admin password, turns 2FA off and signs everyone out. Type 'reset' to continue: ")
		var answer string
		_, _ = fmt.Fscanln(os.Stdin, &answer) // no answer means "cancelled"
		if answer != "reset" {
			return errors.New("cancelled")
		}
	}
	cfg, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	password := auth.InitialPassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if err := db.ResetUser(context.Background(), server.AdminUser, hash); err != nil {
		return err
	}
	_ = db.AddAudit(context.Background(), storage.AuditEntry{Actor: "cli", Action: "account.reset", Target: server.AdminUser, Details: "new password, 2FA off, everyone signed out"})
	_ = server.WriteInitialAdmin(cfg.Server.DataDir, password)
	fmt.Fprintf(stdout, "✔ Admin access reset (2FA is off; everyone was signed out).\n\n  Username: %s\n  Password: %s\n\nYou'll choose a new password when you sign in.\n", server.AdminUser, password)
	return nil
}

// cmdHashPassword prints the bcrypt hash of a password read from standard
// input, for password gates written in the config file. The password is
// read from input, not the command line, so it stays out of shell history.
func cmdHashPassword(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: hostwall hash-password\n\nReads a password from standard input and prints its hash for a site's\npassword.users[].hash in the config file. For example:\n\n  hostwall hash-password < password.txt\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return errUsage
	}
	fmt.Fprint(stderr, "Password (10 or more characters, then Enter): ")
	line, err := bufio.NewReader(io.LimitReader(stdin, 1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	pw := strings.TrimRight(line, "\r\n")
	fmt.Fprintln(stderr)
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, hash)
	return nil
}

// cmdHealth exits 0 when the running HostWall wrote a heartbeat in the last
// 30 seconds, 1 otherwise. For Docker HEALTHCHECK and scripts; the image has
// no curl, so this is the way to check from inside the container.
func cmdHealth(args []string, stdout io.Writer) error {
	var c common
	fs := newFlags("health", &c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, db, err := c.openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	beat, _ := db.Setting(context.Background(), storage.KeyHeartbeat)
	t, err := time.Parse(time.RFC3339, beat)
	if err != nil || time.Since(t) > 30*time.Second {
		return errors.New("not running (no heartbeat in the last 30 seconds)")
	}
	fmt.Fprintln(stdout, "ok")
	return nil
}
