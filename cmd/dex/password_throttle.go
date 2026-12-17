package main

import (
	"fmt"
	"time"

	"github.com/dexidp/dex/server"
)

// parsePasswordLoginThrottle converts the config block into the server's
// settings, parsing the duration strings and rejecting invalid values.
func parsePasswordLoginThrottle(c PasswordLoginThrottle) (server.PasswordLoginThrottleConfig, error) {
	if c.MaxDelayedAttempts < 0 {
		return server.PasswordLoginThrottleConfig{}, fmt.Errorf("oauth2 passwordLoginThrottle maxDelayedAttempts must not be negative, got %d", c.MaxDelayedAttempts)
	}
	out := server.PasswordLoginThrottleConfig{
		MaxFailures:        c.MaxFailures,
		MaxDelayedAttempts: c.MaxDelayedAttempts,
	}

	if c.Window != "" {
		d, err := time.ParseDuration(c.Window)
		if err != nil {
			return out, fmt.Errorf("invalid config value %q for oauth2 passwordLoginThrottle window: %v", c.Window, err)
		}
		if d <= 0 {
			return out, fmt.Errorf("oauth2 passwordLoginThrottle window must be positive, got %q", c.Window)
		}
		out.Window = d
	}

	if c.Delay != "" {
		d, err := time.ParseDuration(c.Delay)
		if err != nil {
			return out, fmt.Errorf("invalid config value %q for oauth2 passwordLoginThrottle delay: %v", c.Delay, err)
		}
		if d < 0 {
			return out, fmt.Errorf("oauth2 passwordLoginThrottle delay must not be negative, got %q", c.Delay)
		}
		out.Delay = d
	}

	return out, nil
}
