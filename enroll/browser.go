package enroll

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
)

// openBrowser opens the URL in the OS default browser.
func openBrowser(ctx context.Context, url string) error {
	switch runtime.GOOS {
	case "linux":
		//nolint:gosec // G204: fixed opener binary; url is an argument, not the command, by design.
		return exec.CommandContext(ctx, "xdg-open", url).Start()
	case "darwin":
		//nolint:gosec // G204: fixed opener binary; url is an argument, not the command, by design.
		return exec.CommandContext(ctx, "open", url).Start()
	case "windows":
		//nolint:gosec // G204: fixed opener binary; url is an argument, not the command, by design.
		return exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		return fmt.Errorf("no browser opener for %s", runtime.GOOS)
	}
}
