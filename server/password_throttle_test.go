package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dexidp/dex/connector"
)

type fakePasswordConn struct {
	user, pass string
	err        error
	calls      int
}

func (f *fakePasswordConn) Prompt() string { return "Username" }

func (f *fakePasswordConn) Login(_ context.Context, _ connector.Scopes, username, password string) (connector.Identity, bool, error) {
	f.calls++
	if f.err != nil {
		return connector.Identity{}, false, f.err
	}
	if username == f.user && password == f.pass {
		return connector.Identity{UserID: "id-" + username, Username: username}, true, nil
	}
	return connector.Identity{}, false, nil
}

// fakeRefreshConn adds Refresh, as the LDAP, keystone and crowd connectors do.
type fakeRefreshConn struct {
	fakePasswordConn
	refreshed bool
}

func (f *fakeRefreshConn) Refresh(_ context.Context, _ connector.Scopes, ident connector.Identity) (connector.Identity, error) {
	f.refreshed = true
	return ident, nil
}

// testThrottle returns a throttle driven by a fake clock, with sleeps recorded
// instead of performed.
func testThrottle(cfg PasswordLoginThrottleConfig, now *time.Time) (*loginThrottle, *[]time.Duration) {
	throttle := newLoginThrottle(cfg, func() time.Time { return *now })
	var sleeps []time.Duration
	throttle.sleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	return throttle, &sleeps
}

func loginWith(t *testing.T, c connector.PasswordConnector, username, password string) (bool, error) {
	t.Helper()
	_, ok, err := c.Login(context.Background(), connector.Scopes{}, username, password)
	return ok, err
}

func TestLoginThrottleDelaysFailuresOnceThresholdReached(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 3, Window: time.Minute, Delay: 5 * time.Second}, &now)
	conn := wrapPasswordConnector(&fakePasswordConn{user: "alice", pass: "secret"}, throttle)
	pc := conn.(connector.PasswordConnector)

	for i := 1; i <= 2; i++ {
		if ok, err := loginWith(t, pc, "alice", "wrong"); ok || err != nil {
			t.Fatalf("attempt %d: want rejected without error, got ok=%v err=%v", i, ok, err)
		}
	}
	if len(*sleeps) != 0 {
		t.Fatalf("failures below threshold should not be delayed, got %v", *sleeps)
	}

	if ok, _ := loginWith(t, pc, "alice", "wrong"); ok {
		t.Fatal("third wrong password should be rejected")
	}
	if len(*sleeps) != 1 || (*sleeps)[0] != 5*time.Second {
		t.Fatalf("third failure should be delayed by 5s, got %v", *sleeps)
	}

	loginWith(t, pc, "alice", "wrong")
	if len(*sleeps) != 2 {
		t.Fatalf("failures while throttled should keep being delayed, got %v", *sleeps)
	}
}

func TestLoginThrottleHonorsCorrectPasswordWhileThrottled(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	upstream := &fakePasswordConn{user: "alice", pass: "secret"}
	pc := wrapPasswordConnector(upstream, throttle).(connector.PasswordConnector)

	loginWith(t, pc, "alice", "wrong")
	loginWith(t, pc, "alice", "wrong")
	if len(*sleeps) != 1 {
		t.Fatalf("expected the user to be throttled, got sleeps %v", *sleeps)
	}

	ok, err := loginWith(t, pc, "alice", "secret")
	if err != nil || !ok {
		t.Fatalf("correct password must be honored while throttled, got ok=%v err=%v", ok, err)
	}
	if len(*sleeps) != 1 {
		t.Fatalf("successful login must not be delayed, got sleeps %v", *sleeps)
	}

	// A successful login clears the count, so one more failure is not throttled.
	loginWith(t, pc, "alice", "wrong")
	if len(*sleeps) != 1 {
		t.Fatalf("failure after a successful login should start from zero, got sleeps %v", *sleeps)
	}
}

func TestLoginThrottleIsPerUsernameCaseInsensitive(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	pc := wrapPasswordConnector(&fakePasswordConn{user: "alice", pass: "secret"}, throttle).(connector.PasswordConnector)

	loginWith(t, pc, "alice", "wrong")
	loginWith(t, pc, "bob", "wrong")
	if len(*sleeps) != 0 {
		t.Fatalf("different usernames must be counted separately, got sleeps %v", *sleeps)
	}

	loginWith(t, pc, "ALICE", "wrong")
	if len(*sleeps) != 1 {
		t.Fatalf("username case must not bypass the throttle, got sleeps %v", *sleeps)
	}
}

func TestLoginThrottleWindowExpires(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	pc := wrapPasswordConnector(&fakePasswordConn{user: "alice", pass: "secret"}, throttle).(connector.PasswordConnector)

	loginWith(t, pc, "alice", "wrong")
	loginWith(t, pc, "alice", "wrong")
	now = now.Add(time.Minute + time.Second)

	loginWith(t, pc, "alice", "wrong")
	if len(*sleeps) != 1 {
		t.Fatalf("failures outside the window should not count, got sleeps %v", *sleeps)
	}
}

func TestLoginThrottleIgnoresUpstreamErrors(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 1, Window: time.Minute, Delay: time.Second}, &now)
	upstream := &fakePasswordConn{err: errors.New("ldap unreachable")}
	pc := wrapPasswordConnector(upstream, throttle).(connector.PasswordConnector)

	for i := 0; i < 3; i++ {
		if _, err := loginWith(t, pc, "alice", "wrong"); err == nil {
			t.Fatal("upstream error should be returned")
		}
	}
	if len(*sleeps) != 0 {
		t.Fatalf("upstream errors are not failed passwords, got sleeps %v", *sleeps)
	}
}

func TestWrapPasswordConnectorKeepsRefresh(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{}, &now)

	withRefresh := wrapPasswordConnector(&fakeRefreshConn{}, throttle)
	rc, ok := withRefresh.(connector.RefreshConnector)
	if !ok {
		t.Fatal("wrapped refresh-capable connector must still implement RefreshConnector")
	}
	if _, err := rc.Refresh(context.Background(), connector.Scopes{}, connector.Identity{}); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	pc := withRefresh.(connector.PasswordConnector)
	if pc.Prompt() != "Username" {
		t.Fatalf("Prompt must pass through, got %q", pc.Prompt())
	}
	if ok, _ := loginWith(t, pc, "alice", "wrong"); ok {
		t.Fatal("wrong password must still be rejected by the wrapped connector")
	}

	passwordOnly := wrapPasswordConnector(&fakePasswordConn{}, throttle)
	if _, ok := passwordOnly.(connector.RefreshConnector); ok {
		t.Fatal("password-only connector must not gain RefreshConnector")
	}
}

func TestWrapPasswordConnectorLeavesOtherConnectorsAlone(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{}, &now)
	callback := struct{}{}
	if got := wrapPasswordConnector(callback, throttle); got != callback {
		t.Fatal("non-password connector must be returned unchanged")
	}
}

func TestWrapPasswordConnectorDisabled(t *testing.T) {
	now := time.Unix(1000, 0)
	if throttle := newLoginThrottle(PasswordLoginThrottleConfig{MaxFailures: -1}, func() time.Time { return now }); throttle != nil {
		t.Fatal("negative MaxFailures must disable throttling")
	}
	upstream := &fakePasswordConn{}
	if got := wrapPasswordConnector(upstream, nil); got != upstream {
		t.Fatal("a nil throttle must return the connector unchanged")
	}
}

func TestLoginThrottleDefaults(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle := newLoginThrottle(PasswordLoginThrottleConfig{}, func() time.Time { return now })
	if throttle.maxFailures != defaultThrottleMaxFailures {
		t.Errorf("maxFailures: want %d, got %d", defaultThrottleMaxFailures, throttle.maxFailures)
	}
	if throttle.window != defaultThrottleWindow {
		t.Errorf("window: want %v, got %v", defaultThrottleWindow, throttle.window)
	}
	if throttle.delay != defaultThrottleDelay {
		t.Errorf("delay: want %v, got %v", defaultThrottleDelay, throttle.delay)
	}
}

func TestLoginThrottleCapsDelayedAttempts(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, sleeps := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 1, Window: time.Minute, Delay: time.Second}, &now)
	pc := wrapPasswordConnector(&fakePasswordConn{user: "alice", pass: "secret"}, throttle).(connector.PasswordConnector)

	// Occupy every delay slot, as if that many failed attempts were waiting.
	for i := 0; i < cap(throttle.delaySlots); i++ {
		throttle.delaySlots <- struct{}{}
	}

	ok, err := loginWith(t, pc, "alice", "wrong")
	if ok || err != ErrPasswordLoginRateLimited {
		t.Fatalf("attempt over the cap: want ErrPasswordLoginRateLimited, got ok=%v err=%v", ok, err)
	}
	if len(*sleeps) != 0 {
		t.Fatalf("attempt over the cap must not wait, got sleeps %v", *sleeps)
	}
	if got := throttle.failures["alice"].count; got != 1 {
		t.Fatalf("attempt over the cap must still be counted, got %d", got)
	}

	ok, err = loginWith(t, pc, "alice", "secret")
	if err != nil || !ok {
		t.Fatalf("correct password must be honored when the cap is reached, got ok=%v err=%v", ok, err)
	}

	// Free one slot. The next failure is delayed and releases the slot again.
	<-throttle.delaySlots
	loginWith(t, pc, "alice", "wrong")
	if len(*sleeps) != 1 {
		t.Fatalf("failure with a free slot should be delayed, got sleeps %v", *sleeps)
	}
	if got := len(throttle.delaySlots); got != cap(throttle.delaySlots)-1 {
		t.Fatalf("delay slot must be released after the wait, %d slots still held", got)
	}
}

func TestLoginThrottleMaxDelayedAttemptsIsConfigurable(t *testing.T) {
	now := time.Unix(1000, 0)

	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxDelayedAttempts: 3}, &now)
	if got := cap(throttle.delaySlots); got != 3 {
		t.Fatalf("configured cap: want 3, got %d", got)
	}

	throttle, _ = testThrottle(PasswordLoginThrottleConfig{}, &now)
	if got := cap(throttle.delaySlots); got != defaultMaxDelayedAttempts {
		t.Fatalf("default cap: want %d, got %d", defaultMaxDelayedAttempts, got)
	}

	throttle, _ = testThrottle(PasswordLoginThrottleConfig{MaxDelayedAttempts: -1}, &now)
	if got := cap(throttle.delaySlots); got != defaultMaxDelayedAttempts {
		t.Fatalf("negative cap should use default: want %d, got %d", defaultMaxDelayedAttempts, got)
	}
}

func TestLoginThrottleBoundsTrackedUsernames(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	throttle.maxTracked = 3

	// alice is throttled. The others each fail once, so they are not.
	throttle.recordFailure("alice")
	throttle.recordFailure("alice")
	for i := 0; i < 100; i++ {
		throttle.recordFailure(string(rune('a'+i%26)) + string(rune('A'+i/26)))
		if len(throttle.failures) > 3 {
			t.Fatalf("map grew to %d entries, cap is 3", len(throttle.failures))
		}
	}
	if _, ok := throttle.failures["alice"]; !ok {
		t.Fatal("a throttled username should be kept while unthrottled ones are available to evict")
	}
}

func TestLoginThrottleEvictsUnthrottledFirst(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	throttle.maxTracked = 2

	throttle.recordFailure("alice")
	throttle.recordFailure("alice") // throttled
	throttle.recordFailure("bob")   // not throttled

	throttle.recordFailure("carol") // map full: bob must go, not alice
	if _, ok := throttle.failures["alice"]; !ok {
		t.Fatal("throttled alice must be kept when an unthrottled entry can be evicted")
	}
	if _, ok := throttle.failures["bob"]; ok {
		t.Fatal("unthrottled bob should be evicted first")
	}
	if _, ok := throttle.failures["carol"]; !ok {
		t.Fatal("new username must be tracked")
	}
}

func TestLoginThrottleEvictsOldestThrottledWhenFull(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)
	throttle.maxTracked = 2

	throttle.recordFailure("alice")
	throttle.recordFailure("alice") // throttled, older
	now = now.Add(time.Second)
	throttle.recordFailure("bob")
	throttle.recordFailure("bob") // throttled, newer

	throttle.recordFailure("carol") // every entry throttled: oldest (alice) goes
	if _, ok := throttle.failures["alice"]; ok {
		t.Fatal("oldest throttled entry should be evicted when all entries are throttled")
	}
	if _, ok := throttle.failures["bob"]; !ok {
		t.Fatal("newer throttled entry should be kept")
	}
	if _, ok := throttle.failures["carol"]; !ok {
		t.Fatal("new username must be tracked")
	}
	if len(throttle.failures) != 2 {
		t.Fatalf("map should hold 2 entries, got %d", len(throttle.failures))
	}
}

// TestLoginThrottleWindowResetStartsFreshCount covers a failure arriving after
// the window has passed. The cleanup runs on the first call past the window,
// so the failure must start a fresh count of 1, and the stale record for the
// same username must not carry over.
func TestLoginThrottleWindowResetStartsFreshCount(t *testing.T) {
	t0 := time.Unix(1000, 0)
	now := t0
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 2, Window: time.Minute, Delay: time.Second}, &now)

	throttle.recordFailure("alice") // sweep runs here, window starts at t0
	throttle.recordFailure("bob")

	// Inside the window: alice is throttled, and no sweep is due yet.
	now = t0.Add(30 * time.Second)
	if !throttle.recordFailure("alice") {
		t.Fatal("alice should be throttled at her second failure inside the window")
	}

	// Just past the window: the sweep removes the expired records, and alice
	// starts over.
	now = t0.Add(time.Minute + time.Second)
	if throttle.recordFailure("alice") {
		t.Fatal("a failure past the window must not be throttled")
	}
	if got := throttle.failures["alice"].count; got != 1 {
		t.Fatalf("count after window reset: want 1, got %d", got)
	}
	if got := throttle.failures["alice"].windowStart; !got.Equal(now) {
		t.Fatalf("window should restart at the new failure: want %v, got %v", now, got)
	}
	if _, ok := throttle.failures["bob"]; ok {
		t.Fatal("expired record for bob should be swept")
	}
}

func TestLoginThrottleSweepsExpiredRecords(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle, _ := testThrottle(PasswordLoginThrottleConfig{MaxFailures: 5, Window: time.Minute, Delay: time.Second}, &now)

	throttle.recordFailure("stale-user")
	now = now.Add(2 * time.Minute)
	throttle.recordFailure("fresh-user")

	if _, ok := throttle.failures["stale-user"]; ok {
		t.Fatal("expired record should be swept")
	}
	if _, ok := throttle.failures["fresh-user"]; !ok {
		t.Fatal("current record must be kept")
	}
}
