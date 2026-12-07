//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/hostwall/hostwall/internal/config"
)

const (
	serviceName    = "HostWall"
	serviceDisplay = "HostWall web application firewall"
	serviceDesc    = "Reverse proxy, web application firewall and dashboard. https://www.hostwall.io"
	maxServiceLog  = 20 << 20
)

func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// serviceLogPath is where the service writes its log: there is no console.
func serviceLogPath() string {
	return filepath.Join(filepath.Dir(config.DefaultDataDir()), "hostwall.log")
}

// runService runs "hostwall run" under the Windows service manager.
func runService(args []string) int {
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	logPath := serviceLogPath()
	_ = os.MkdirAll(filepath.Dir(logPath), 0o750)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > maxServiceLog {
		_ = os.Rename(logPath, logPath+".old")
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		if el, err2 := eventlog.Open(serviceName); err2 == nil {
			_ = el.Error(1, "cannot open log file "+logPath+": "+err.Error())
			_ = el.Close()
		}
		return 1
	}
	defer logFile.Close()
	h := &serviceHandler{args: args, log: logFile}
	if err := svc.Run(serviceName, h); err != nil {
		fmt.Fprintln(logFile, "service failed:", err)
		return 1
	}
	return h.exit
}

type serviceHandler struct {
	args []string
	log  io.Writer
	exit int
}

func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runServer(ctx, h.args, h.log) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				fmt.Fprintln(h.log, "hostwall stopped:", err)
				h.exit = 1
				return true, 1 // Windows counts it as a failure and restarts it
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						fmt.Fprintln(h.log, "hostwall stopped:", err)
					}
				case <-time.After(30 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func cmdService(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return serviceUsage(stdout)
	}
	sub, rest := args[0], args[1:]
	var c common
	fs := newFlags("service "+sub, &c)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	switch sub {
	case "install":
		return serviceInstall(stdout, c)
	case "uninstall", "remove":
		return serviceUninstall(stdout)
	case "start":
		return serviceStart(stdout)
	case "stop":
		return serviceStop(stdout)
	case "status":
		return serviceStatus(stdout)
	}
	return serviceUsage(stdout)
}

func serviceUsage(w io.Writer) error {
	fmt.Fprintln(w, `Usage: hostwall service <install|uninstall|start|stop|status> [--config <file>] [--data <dir>]

  install     Register HostWall as a Windows service that starts with Windows
  uninstall   Stop and remove the service (config and data are kept)
  start       Start the service
  stop        Stop the service
  status      Show whether the service is running

Run these in an Administrator PowerShell. The service runs "hostwall run"
with the --config and --data given to install, and logs to `+serviceLogPath()+`.`)
	return flag.ErrHelp
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("access denied: run this in an Administrator PowerShell")
	}
	return m, err
}

func serviceInstall(stdout io.Writer, c common) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	if _, err := c.load(); err != nil {
		return fmt.Errorf("the config doesn't load, so the service wouldn't start: %w", err)
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return errors.New("the HostWall service is already installed; run \"hostwall service uninstall\" first to change it")
	}
	runArgs := []string{"run", "--config", c.config}
	if c.data != "" {
		runArgs = append(runArgs, "--data", c.data)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: serviceDisplay,
		Description: serviceDesc,
		StartType:   mgr.StartAutomatic,
	}, runArgs...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	// Restart after a crash: at once, then after 10 s, then every minute.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60)
	_ = eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but starting failed: %w (see %s)", err, serviceLogPath())
	}
	fmt.Fprintf(stdout, "Installed and started the %s service.\n  Program: %s %s\n  Log:     %s\n", serviceName, exe, strings.Join(runArgs, " "), serviceLogPath())
	fmt.Fprintln(stdout, "It starts with Windows and restarts if it stops unexpectedly. The first admin password is in the log and in the data directory (initial-admin.txt).")
	return nil
}

func serviceUninstall(stdout io.Writer) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the HostWall service isn't installed")
	}
	defer s.Close()
	_ = stopAndWait(s)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("remove service: %w", err)
	}
	_ = eventlog.Remove(serviceName)
	fmt.Fprintln(stdout, "Removed the HostWall service. The program, config and data are still there.")
	return nil
}

func serviceStart(stdout io.Writer) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the HostWall service isn't installed; run \"hostwall service install\"")
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start: %w (see %s)", err, serviceLogPath())
	}
	fmt.Fprintln(stdout, "Started the HostWall service.")
	return nil
}

func serviceStop(stdout io.Writer) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the HostWall service isn't installed")
	}
	defer s.Close()
	if err := stopAndWait(s); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Stopped the HostWall service.")
	return nil
}

func stopAndWait(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("stop: %w", err)
	}
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if st, err = s.Query(); err != nil || st.State == svc.Stopped {
			return err
		}
	}
	return errors.New("the service didn't stop within 40 seconds")
}

func serviceStatus(stdout io.Writer) error {
	// Query rights only, so this works without Administrator.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("open service manager: %w", err)
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		fmt.Fprintln(stdout, "The HostWall service isn't installed.")
		return nil
	}
	s := &mgr.Service{Name: serviceName, Handle: h}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	state := map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
		svc.Running: "running", svc.Paused: "paused"}[st.State]
	if state == "" {
		state = fmt.Sprint(st.State)
	}
	fmt.Fprintf(stdout, "HostWall service: %s\nLog: %s\n", state, serviceLogPath())
	return nil
}

// restartWindowsService restarts the HostWall service after an upgrade, if
// it is installed and running. handled is false when there is none.
func restartWindowsService(stdout io.Writer) (handled bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, nil
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, nil
	}
	defer s.Close()
	if st, err := s.Query(); err != nil || st.State != svc.Running {
		return false, nil
	}
	fmt.Fprintln(stdout, "Restarting the HostWall service ...")
	if err := stopAndWait(s); err != nil {
		return true, err
	}
	if err := s.Start(); err != nil {
		return true, fmt.Errorf("start: %w (see %s)", err, serviceLogPath())
	}
	fmt.Fprintln(stdout, "✔ The HostWall service is running the new version")
	return true, nil
}
