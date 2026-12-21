package server

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/dexidp/dex/connector"
)

const (
	defaultThrottleMaxFailures = 10
	defaultThrottleWindow      = 15 * time.Minute
	defaultThrottleDelay       = 2 * time.Second

	// defaultMaxDelayedAttempts caps how many failed attempts may wait at
	// once. Each delayed request holds a goroutine, so without a cap the
	// number of held goroutines grows with concurrency.
	defaultMaxDelayedAttempts = 64

	// defaultMaxTrackedUsernames caps the failure map. Without a cap, every
	// distinct wrong username adds an entry that is only removed after its
	// window expires, so a flood of usernames grows memory without limit.
	defaultMaxTrackedUsernames = 10000
)

// ErrPasswordLoginRateLimited is returned when a failed password login cannot
// be delayed because the delay cap is full. The attempt is rejected, not
// accepted or silently treated as an ordinary wrong password, so the throttle
// stays in force under concurrent load.
var ErrPasswordLoginRateLimited = errors.New("too many concurrent failed password logins")

// PasswordLoginThrottleConfig controls throttling of failed password logins.
//
// Failures are counted per username (case-insensitive) across every password
// login path: the browser login form and the OAuth2 password grant both go
// through the connector, so the throttle is applied once, when the connector
// is opened.
type PasswordLoginThrottleConfig struct {
	// MaxFailures is the number of failed logins for a username within Window
	// after which further failed attempts for that username are delayed.
	// Zero selects the default (10). A negative value disables throttling.
	MaxFailures int

	// Window is the period over which failures are counted, measured from the
	// first failure. Zero selects the default (15 minutes).
	Window time.Duration

	// Delay is applied to each failed attempt once a username is throttled.
	// Zero selects the default (2 seconds).
	Delay time.Duration

	// MaxDelayedAttempts caps how many failed attempts may wait at the same
	// time, across all usernames. Failed attempts over the cap are rejected
	// with ErrPasswordLoginRateLimited (HTTP 429) instead of waiting. Zero
	// selects the default (64). Negative values are treated as the default.
	MaxDelayedAttempts int
}

// loginThrottle tracks failed password logins per username.
//
// Correct credentials are always passed through, even while a username is
// throttled, so a legitimate user is never locked out of a correct password.
// The throttle only slows down failed attempts.
type loginThrottle struct {
	maxFailures int
	window      time.Duration
	delay       time.Duration
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error

	// delaySlots holds one token per failed attempt currently waiting. A full
	// channel means the cap is reached.
	delaySlots chan struct{}

	// maxTracked bounds len(failures). See evictLocked.
	maxTracked int

	mu        sync.Mutex
	failures  map[string]failureRecord
	lastSweep time.Time
}

type failureRecord struct {
	count       int
	windowStart time.Time
}

// newLoginThrottle returns nil when throttling is disabled.
func newLoginThrottle(c PasswordLoginThrottleConfig, now func() time.Time) *loginThrottle {
	if c.MaxFailures < 0 {
		return nil
	}
	t := &loginThrottle{
		maxFailures: c.MaxFailures,
		window:      c.Window,
		delay:       c.Delay,
		now:         now,
		sleep:       sleepContext,
		maxTracked:  defaultMaxTrackedUsernames,
		failures:    make(map[string]failureRecord),
	}
	if t.maxFailures == 0 {
		t.maxFailures = defaultThrottleMaxFailures
	}
	if t.window <= 0 {
		t.window = defaultThrottleWindow
	}
	if t.delay == 0 {
		t.delay = defaultThrottleDelay
	}
	if t.delay < 0 {
		t.delay = 0
	}
	maxDelayed := c.MaxDelayedAttempts
	if maxDelayed <= 0 {
		maxDelayed = defaultMaxDelayedAttempts
	}
	t.delaySlots = make(chan struct{}, maxDelayed)
	return t
}

// recordFailure counts a failed login and reports whether the username is now
// throttled.
func (t *loginThrottle) recordFailure(username string) bool {
	now := t.now()
	key := strings.ToLower(username)

	t.mu.Lock()
	defer t.mu.Unlock()

	t.sweepLocked(now)

	if _, tracked := t.failures[key]; !tracked && len(t.failures) >= t.maxTracked {
		t.evictLocked()
	}

	r := t.failures[key]
	if r.count == 0 || now.Sub(r.windowStart) >= t.window {
		r = failureRecord{windowStart: now}
	}
	r.count++
	t.failures[key] = r

	return r.count >= t.maxFailures
}

// reset clears the failure count for a username after a successful login.
func (t *loginThrottle) reset(username string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, strings.ToLower(username))
}

// sweepLocked drops expired records at most once per window, so memory stays
// bounded when many distinct usernames are tried. Caller must hold t.mu.
func (t *loginThrottle) sweepLocked(now time.Time) {
	if now.Sub(t.lastSweep) < t.window {
		return
	}
	t.lastSweep = now
	for key, r := range t.failures {
		if now.Sub(r.windowStart) >= t.window {
			delete(t.failures, key)
		}
	}
}

// evictLocked makes room for one new username once the map is full. It evicts
// an unthrottled username first, since losing that count costs least. Only
// when every tracked username is throttled does it evict the oldest throttled
// one. Evicting a throttled username lets an attacker who floods the map reset
// that user's throttle, which is the trade-off for keeping new names tracked.
// Caller must hold t.mu.
func (t *loginThrottle) evictLocked() {
	for key, r := range t.failures {
		if r.count < t.maxFailures {
			delete(t.failures, key)
			return
		}
	}

	var oldestKey string
	var oldest time.Time
	first := true
	for key, r := range t.failures {
		if first || r.windowStart.Before(oldest) {
			oldestKey, oldest, first = key, r.windowStart, false
		}
	}
	delete(t.failures, oldestKey)
}

// throttledPassword wraps a password connector.
type throttledPassword struct {
	inner    connector.PasswordConnector
	throttle *loginThrottle
}

// throttledPasswordRefresh also forwards RefreshConnector, which every password
// connector in this repository implements. Refresh must keep working after
// wrapping, so it is promoted from the embedded connector.
type throttledPasswordRefresh struct {
	throttledPassword
	connector.RefreshConnector
}

var (
	_ connector.PasswordConnector = throttledPassword{}
	_ connector.PasswordConnector = throttledPasswordRefresh{}
	_ connector.RefreshConnector  = throttledPasswordRefresh{}
)

// Prompt returns the inner connector's username prompt.
func (p throttledPassword) Prompt() string {
	return p.inner.Prompt()
}

// Login checks the credentials with the inner connector. Successful logins
// clear the username's failures. Failed logins are counted, and once the
// username is throttled each failure is delayed. Upstream errors are returned
// as-is and are not counted as failed passwords.
func (p throttledPassword) Login(ctx context.Context, s connector.Scopes, username, password string) (connector.Identity, bool, error) {
	identity, ok, err := p.inner.Login(ctx, s, username, password)
	if err != nil {
		return identity, false, err
	}
	if ok {
		p.throttle.reset(username)
		return identity, true, nil
	}

	if p.throttle.recordFailure(username) && p.throttle.delay > 0 {
		select {
		case p.throttle.delaySlots <- struct{}{}:
			defer func() { <-p.throttle.delaySlots }()
		default:
			// The cap is reached. The failure is counted and the attempt is
			// rejected with ErrPasswordLoginRateLimited. It neither waits nor
			// falls through to a fast 401, so more concurrent requests cannot
			// bypass the throttle.
			return connector.Identity{}, false, ErrPasswordLoginRateLimited
		}
		if err := p.throttle.sleep(ctx, p.throttle.delay); err != nil {
			return connector.Identity{}, false, err
		}
	}
	return connector.Identity{}, false, nil
}

// wrapPasswordConnector applies the password login throttle to c. Connectors
// that are not password connectors, and all connectors when throttling is
// disabled, are returned unchanged.
func wrapPasswordConnector(c connector.Connector, throttle *loginThrottle) connector.Connector {
	if throttle == nil {
		return c
	}
	pc, ok := c.(connector.PasswordConnector)
	if !ok {
		return c
	}
	base := throttledPassword{inner: pc, throttle: throttle}
	if rc, ok := c.(connector.RefreshConnector); ok {
		return throttledPasswordRefresh{throttledPassword: base, RefreshConnector: rc}
	}
	return base
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
