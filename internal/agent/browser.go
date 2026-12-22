package agent

import (
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
	"strings"

	"github.com/dervgen/graft-common/deviceauth"
)

// ValidateBrowserURL verifies that rawURL is a safe HTTPS origin (or loopback HTTP)
// without userinfo, fragments, or control characters before handing it to an OS browser.
// Query strings (such as ?code=XXXX-XXXX) are preserved.
func ValidateBrowserURL(rawURL string) (string, error) {
	for i := range len(rawURL) {
		if rawURL[i] < 0x20 || rawURL[i] == 0x7f {
			return "", errors.New("agent: browser URL must not contain control characters")
		}
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("agent: browser URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("agent: invalid browser URL %q", rawURL)
	}
	if u.User != nil || u.Fragment != "" {
		return "", errors.New("agent: browser URL must not include userinfo or fragment")
	}
	origin := u.Scheme + "://" + u.Host
	if _, err := deviceauth.ValidateServerURL(origin); err != nil {
		return "", fmt.Errorf("agent: unsafe browser URL: %w", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// OpenBrowser launches the OS default browser for a validated HTTPS (or loopback HTTP)
// URL without invoking a shell.
func OpenBrowser(rawURL string) error {
	safeURL, err := ValidateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", safeURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL)
	default:
		cmd = exec.Command("xdg-open", safeURL)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("agent: open browser: %w", err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}
