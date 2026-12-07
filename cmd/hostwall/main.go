// Command hostwall is the single binary that runs the hostwall web
// application firewall: reverse proxy, WAF engine and dashboard.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/hostwall/hostwall/internal/version"
)

const usage = `HostWall - open-source, self-hosted web application firewall

Usage:
  hostwall <command> [flags]

Commands:
  run        Start the proxy, WAF and dashboard
  validate   Check the configuration file
  reload     Apply configuration changes to a running hostwall
  status     Show whether HostWall is running, its sites and recent traffic
  health     Exit 0 if HostWall is running (for Docker and scripts)
  site       Add, list, remove or change protected sites
  logs       Show security events (blocked and monitored requests)
  backup     Write config, data and certificates to one file
  restore    Restore from a backup file
  admin      Reset dashboard access ("admin reset")
  hash-password  Hash a password for a site's password gate
  service    Install and control the Windows service
  upgrade    Upgrade to the latest signed release
  version    Print version information
  help       Show this help

Common flags:
  --config <file>   config file (default: %s)
  --data <dir>      data directory (overrides server.data_dir)

Run "hostwall <command> --help" for command flags. Docs: https://www.hostwall.io/docs/v1/cli/
`

func main() {
	if runningAsService() { // started by the Windows service manager
		os.Exit(runService(os.Args[1:]))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// errUsage means the error was already explained with usage text.
var errUsage = errors.New("usage")

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stdout, usage, defaultConfigPath())
		return 0
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprintf(stdout, usage, defaultConfigPath())
		return 0
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "run":
		err = cmdRun(rest, stderr)
	case "validate":
		err = cmdValidate(rest, stdout)
	case "reload":
		err = cmdReload(rest, stdout)
	case "status":
		err = cmdStatus(rest, stdout)
	case "health":
		err = cmdHealth(rest, stdout)
	case "site":
		err = cmdSite(rest, stdout)
	case "logs":
		err = cmdLogs(rest, stdout)
	case "backup":
		err = cmdBackup(rest, stdout)
	case "restore":
		err = cmdRestore(rest, stdout)
	case "admin":
		err = cmdAdmin(rest, stdout)
	case "upgrade":
		err = cmdUpgrade(rest, stdout)
	case "service":
		err = cmdService(rest, stdout)
	case "hash-password":
		err = cmdHashPassword(rest, os.Stdin, stdout, stderr)
	case "internal-running": // used by upgrade; not listed in help
		err = cmdRunning(rest, stdout)
	default:
		fmt.Fprintf(stderr, "hostwall: unknown command %q\n\n", cmd)
		fmt.Fprintf(stderr, usage, defaultConfigPath())
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	default:
		fmt.Fprintf(stderr, "hostwall %s: %v\n", cmd, err)
		return 1
	}
}
