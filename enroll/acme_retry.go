package enroll

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const maxEnrollmentAttempts = 3

// enrollmentBackoff bounds repeated server errors and bad nonces. The ACME
// client's default retries until the caller's deadline, hiding persistent
// failures behind minutes of apparent inactivity.
func enrollmentBackoff(progress func(string)) func(int, *http.Request, *http.Response) time.Duration {
	return func(n int, req *http.Request, resp *http.Response) time.Duration {
		if n >= maxEnrollmentAttempts {
			return 0
		}
		delay := time.Second << (n - 1)
		if value := resp.Header.Get("Retry-After"); value != "" {
			if seconds, err := strconv.Atoi(value); err == nil && seconds > 0 {
				// Do not overflow a duration or retry earlier than requested.
				if seconds > int(defaultHTTPTimeout/time.Second) {
					return 0
				}
				delay = time.Duration(seconds) * time.Second
			} else if date, err := http.ParseTime(value); err == nil {
				delay = max(delay, time.Until(date))
			}
		}
		if delay > defaultHTTPTimeout {
			return 0
		}
		progress(fmt.Sprintf("ACME %s %s: HTTP %d; retry %d/%d in %s",
			req.Method, req.URL.Path, resp.StatusCode, n, maxEnrollmentAttempts-1, delay))
		return delay
	}
}
