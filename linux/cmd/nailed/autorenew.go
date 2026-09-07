package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The systemd user units below are the same files as linux/contrib/systemd/
// (a test keeps them identical); enable-autorenew installs them into the
// user's unit directory and starts the timer, the Linux analog of the macOS
// enable-login-item, while the contrib copies are for packagers.

const (
	renewServiceUnit = "nailed-renew.service"
	renewTimerUnit   = "nailed-renew.timer"
	systemctlTimeout = 30 * time.Second
)

const renewService = `[Unit]
Description=nailed certificate renewal (ACME device-attest-01, no SSO)
Documentation=https://github.com/ne-bknn/nailed
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Exit 3 means the stored ACME account or device registration is gone and an
# interactive 'nailed enroll -ra <URL>' is needed; it shows as a failed run.
ExecStart=%h/.local/bin/nailed renew -if-needed
`

const renewTimer = `[Unit]
Description=Hourly nailed certificate renewal check

[Timer]
OnCalendar=hourly
RandomizedDelaySec=15m
Persistent=true
Unit=nailed-renew.service

[Install]
WantedBy=timers.target
`

// userUnitDir is where systemd --user looks for the user's own units.
func userUnitDir() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "systemd", "user"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "systemd", "user"), nil
}

func cmdEnableAutorenew(args []string) error {
	fs := flag.NewFlagSet("enable-autorenew", flag.ExitOnError)
	_ = fs.Parse(args)

	dir, err := userUnitDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: systemd user unit dir is conventionally 0755
		return err
	}
	for name, body := range map[string]string{renewServiceUnit: renewService, renewTimerUnit: renewTimer} {
		//nolint:gosec // G306: unit files are not secrets; systemd reads them as the user
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "wrote %s and %s to %s\n", renewServiceUnit, renewTimerUnit, dir)
	if err := systemctlUser("daemon-reload"); err != nil {
		return manualSteps(err)
	}
	if err := systemctlUser("enable", "--now", renewTimerUnit); err != nil {
		return manualSteps(err)
	}
	fmt.Println("Auto-renewal enabled: 'nailed renew -if-needed' runs hourly.")
	fmt.Println("Check with: systemctl --user status " + renewTimerUnit)
	fmt.Println("The unit runs %h/.local/bin/nailed; install the binary there or edit ExecStart.")
	return nil
}

func cmdDisableAutorenew(args []string) error {
	fs := flag.NewFlagSet("disable-autorenew", flag.ExitOnError)
	_ = fs.Parse(args)

	dir, err := userUnitDir()
	if err != nil {
		return err
	}
	stopErr := systemctlUser("disable", "--now", renewTimerUnit)
	var rmErrs []error
	for _, name := range []string{renewTimerUnit, renewServiceUnit} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			rmErrs = append(rmErrs, err)
		}
	}
	if err := errors.Join(rmErrs...); err != nil {
		return err
	}
	if stopErr != nil {
		return manualSteps(stopErr)
	}
	if err := systemctlUser("daemon-reload"); err != nil {
		return manualSteps(err)
	}
	fmt.Println("Auto-renewal disabled.")
	return nil
}

// systemctlUser runs `systemctl --user <args>` and folds its output into
// the error.
func systemctlUser(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	//nolint:gosec // G204: fixed binary (systemctl); the arguments are our own verbs and unit names
	cmd := exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// manualSteps turns a systemctl failure into an error that tells the user
// how to finish by hand (no user session bus, no systemd, ...).
func manualSteps(err error) error {
	return fmt.Errorf("%w\nunit files are in place; finish manually with:\n"+
		"  systemctl --user daemon-reload\n"+
		"  systemctl --user enable --now %s", err, renewTimerUnit)
}
