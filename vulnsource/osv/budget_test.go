package osv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// roundTripFunc stands in for the network: no socket, no real upstream.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// tick advances the fake clock without recording a wait: it is how the fake
// upstream makes requests take time.
func (c *fakeClock) tick(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// upstream is a fake advisory-detail service. answer decides, for the n-th
// request overall and the attempt-th request for id, what it returns. Each
// request advances the clock by latency, which is per request with requests
// in flight side by side (40ms is ~0.3s each, eight at a time), so a large
// batch takes (fake) time, as ~1,450 records do against intel.klarlabs.de.
type upstream struct {
	mu       sync.Mutex
	calls    int
	attempts map[string]int
	clock    *fakeClock
	latency  time.Duration
	answer   func(n, attempt int, id string, elapsed time.Duration) (status int, retryAfter string)
}

func (u *upstream) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		u.mu.Lock()
		u.calls++
		if u.attempts == nil {
			u.attempts = map[string]int{}
		}
		u.attempts[id]++
		n, attempt := u.calls, u.attempts[id]
		u.mu.Unlock()
		u.clock.tick(u.latency)

		status, retryAfter := u.answer(n, attempt, id, u.clock.now().Sub(time.Unix(0, 0)))
		if status == transportError {
			return nil, errors.New("connection reset by peer")
		}
		h := http.Header{}
		body := ""
		if retryAfter != "" {
			h.Set("Retry-After", retryAfter)
		}
		if status == http.StatusOK {
			body = fmt.Sprintf(`{"id":%q,"summary":"hydrated"}`, id)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
}

// transportError, as a status, makes the fake upstream fail below HTTP.
const transportError = -1

func (u *upstream) attemptsFor(id string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.attempts[id]
}

func (u *upstream) total() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func manyIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("DEBIAN-CVE-2026-%05d", i)
	}
	return ids
}

// Hydration of ~1,450 advisories, as for a Debian bookworm base image (#30).
// The upstream hiccups late, long after the first seconds; a retry budget
// shared by the whole lookup made every late hiccup final. Each record must
// get its own retries, and a record that truly cannot be hydrated must still
// be reported, within the phase's bounds.
func TestHydration_RetryBudgetIsPerRecord(t *testing.T) {
	const n = 1450
	late := func(call int) bool { return call > 1000 }
	stubborn := "DEBIAN-CVE-2026-00007"
	maxCalls := (2*hydrateConcurrency + hydrateConcurrency) * (1 + len(defaultRetry().backoffs))
	start := time.Unix(0, 0)
	phaseCap := defaultRetry().phaseBase + n*defaultRetry().phasePerID

	tests := []struct {
		name    string
		latency time.Duration
		// overlap is how many waits the fake clock lets run side by side;
		// zero means hydrateConcurrency. A 429 cuts concurrency, down to one
		// waiter, where dividing by eight would let a record wait eight times
		// longer than the clock moves: rows with 429s count waits serially,
		// which never lets the clock run slower than any one record's waiting.
		overlap int
		answer  func(call, attempt int, id string, elapsed time.Duration) (int, string)
		// wantFailed is how many records must end unhydrated, -1 for all.
		wantFailed int
		check      func(t *testing.T, up *upstream, clock *fakeClock, failed []string)
	}{
		{
			name:    "late 503s hydrate",
			latency: 40 * time.Millisecond,
			answer: func(call, attempt int, _ string, _ time.Duration) (int, string) {
				if late(call) && attempt == 1 {
					return http.StatusServiceUnavailable, ""
				}
				return http.StatusOK, ""
			},
			check: func(t *testing.T, _ *upstream, clock *fakeClock, _ []string) {
				if el := clock.now().Sub(start); el < 30*time.Second {
					t.Errorf("hydration took %v; the failures were not late enough to test #30", el)
				}
			},
		},
		{
			name:    "late transport errors hydrate",
			latency: 40 * time.Millisecond,
			answer: func(call, attempt int, _ string, _ time.Duration) (int, string) {
				if late(call) && attempt <= 2 {
					return transportError, ""
				}
				return http.StatusOK, ""
			},
		},
		{
			name:    "a late burst of 429s honours Retry-After and hydrates",
			latency: 40 * time.Millisecond,
			answer: func(call, attempt int, _ string, _ time.Duration) (int, string) {
				if late(call) && call <= 1100 && attempt == 1 {
					return http.StatusTooManyRequests, "3"
				}
				return http.StatusOK, ""
			},
			check: func(t *testing.T, _ *upstream, clock *fakeClock, _ []string) {
				clock.mu.Lock()
				defer clock.mu.Unlock()
				for _, d := range clock.slept {
					if d < 3*time.Second {
						t.Fatalf("waited %v after a 429 asking for 3s", d)
					}
				}
			},
		},
		{
			name:    "a 30s rate-limit window without Retry-After hydrates",
			latency: 40 * time.Millisecond,
			overlap: 1,
			answer:  throttleWindow(30*time.Second, ""),
			check:   windowRefusedSome,
		},
		{
			name:    "a 60s rate-limit window with Retry-After 20 hydrates",
			latency: 40 * time.Millisecond,
			overlap: 1,
			answer:  throttleWindow(60*time.Second, "20"),
			check:   windowRefusedSome,
		},
		{
			name:    "one advisory that never answers is reported, the rest hydrate",
			latency: 40 * time.Millisecond,
			answer: func(_, _ int, id string, _ time.Duration) (int, string) {
				if id == stubborn {
					return http.StatusBadGateway, ""
				}
				return http.StatusOK, ""
			},
			wantFailed: 1,
			check: func(t *testing.T, up *upstream, _ *fakeClock, failed []string) {
				if failed[0] != stubborn {
					t.Errorf("failed = %v, want %s", failed, stubborn)
				}
				if got, want := up.attemptsFor(stubborn), 1+len(defaultRetry().backoffs); got != want {
					t.Errorf("the stubborn advisory was tried %d times, want %d", got, want)
				}
			},
		},
		{
			name:    "Retry-After beyond what a scan honours is not waited for",
			latency: 40 * time.Millisecond,
			answer: func(_, _ int, id string, _ time.Duration) (int, string) {
				if id == stubborn {
					return http.StatusTooManyRequests, "3600"
				}
				return http.StatusOK, ""
			},
			wantFailed: 1,
			check: func(t *testing.T, up *upstream, _ *fakeClock, _ []string) {
				if got := up.attemptsFor(stubborn); got != 1 {
					t.Errorf("an hour's Retry-After was retried: %d attempts", got)
				}
			},
		},
		{
			name:    "an upstream that only ever answers 429 degrades every record, within the cap",
			latency: 40 * time.Millisecond,
			overlap: 1,
			answer: func(int, int, string, time.Duration) (int, string) {
				return http.StatusTooManyRequests, ""
			},
			wantFailed: -1,
			check: func(t *testing.T, _ *upstream, clock *fakeClock, _ []string) {
				if el := clock.now().Sub(start); el > phaseCap+time.Second {
					t.Errorf("a rate limit that never lifts held the scan for %v, past the cap of %v", el, phaseCap)
				}
			},
		},
		{
			name:    "a dead upstream degrades every record, fast",
			latency: 40 * time.Millisecond,
			answer: func(int, int, string, time.Duration) (int, string) {
				return http.StatusServiceUnavailable, ""
			},
			wantFailed: -1,
			check: func(t *testing.T, up *upstream, clock *fakeClock, _ []string) {
				if got := up.total(); got > maxCalls {
					t.Errorf("a dead upstream got %d requests, want at most %d", got, maxCalls)
				}
				if el := clock.now().Sub(start); el > time.Minute {
					t.Errorf("a dead upstream held the scan for %v", el)
				}
			},
		},
		{
			name:    "a dead upstream that drops connections degrades every record, fast",
			latency: 40 * time.Millisecond,
			answer: func(int, int, string, time.Duration) (int, string) {
				return transportError, ""
			},
			wantFailed: -1,
			check: func(t *testing.T, up *upstream, _ *fakeClock, _ []string) {
				if got := up.total(); got > maxCalls {
					t.Errorf("a dead upstream got %d requests, want at most %d", got, maxCalls)
				}
			},
		},
		{
			name:    "an upstream too slow for the phase cap degrades what it did not reach",
			latency: time.Second,
			answer: func(int, int, string, time.Duration) (int, string) {
				return http.StatusOK, ""
			},
			wantFailed: -2, // some, not all
			check: func(t *testing.T, up *upstream, clock *fakeClock, failed []string) {
				if got := up.total() + len(failed); got != n {
					t.Errorf("requested %d + failed %d != %d: a record was neither fetched nor reported", up.total(), len(failed), n)
				}
				if el := clock.now().Sub(start); el > phaseCap+time.Duration(hydrateConcurrency)*time.Second {
					t.Errorf("hydration ran %v, past its cap of %v", el, phaseCap)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			overlap := tc.overlap
			if overlap == 0 {
				overlap = hydrateConcurrency
			}
			clock := &fakeClock{t: start, overlap: overlap}
			up := &upstream{clock: clock, latency: tc.latency, answer: tc.answer}
			ids := manyIDs(n)
			out, failed := fetchVulnDetails(context.Background(), up.client(), "https://osv.invalid", nil, nil, ids, clock.defaults())

			switch tc.wantFailed {
			case -1:
				if len(failed) != n || len(out) != 0 {
					t.Fatalf("%d hydrated, %d failed; a dead upstream must fail every record", len(out), len(failed))
				}
			case -2:
				if len(failed) == 0 || len(failed) == n || len(out)+len(failed) != n {
					t.Fatalf("%d hydrated, %d failed; want some of each, accounting for all %d", len(out), len(failed), n)
				}
			default:
				if len(failed) != tc.wantFailed || len(out) != n-tc.wantFailed {
					t.Fatalf("%d hydrated, %d failed (%v...), want %d failed",
						len(out), len(failed), failed[:min(len(failed), 3)], tc.wantFailed)
				}
			}
			if tc.check != nil {
				tc.check(t, up, clock, failed)
			}
		})
	}
}

// throttleWindow answers 429, with retryAfter, to every request from call 300
// until d has passed since that call, and 200 otherwise.
func throttleWindow(d time.Duration, retryAfter string) func(int, int, string, time.Duration) (int, string) {
	var (
		mu    sync.Mutex
		begin time.Duration = -1
	)
	return func(call, _ int, _ string, elapsed time.Duration) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if call == 300 {
			begin = elapsed
		}
		if begin >= 0 && elapsed < begin+d {
			return http.StatusTooManyRequests, retryAfter
		}
		return http.StatusOK, ""
	}
}

// windowRefusedSome checks the window was long enough to matter: every record
// hydrating (the table checks that) then means it was not taken for an outage.
func windowRefusedSome(t *testing.T, up *upstream, clock *fakeClock, _ []string) {
	t.Helper()
	if up.total() <= 1450 {
		t.Errorf("only %d requests: the rate-limit window refused nothing", up.total())
	}
}

// The phase cap grows with the work, up to an absolute ceiling.
func TestHydration_PhaseCap(t *testing.T) {
	start := time.Unix(0, 0)
	clock := &fakeClock{t: start}
	tests := []struct {
		ids  int
		want time.Duration
	}{
		{1, 2*time.Minute + 100*time.Millisecond},
		{1450, 2*time.Minute + 145*time.Second},
		{7800, 15 * time.Minute},
		{10000, 15 * time.Minute},
	}
	for _, tc := range tests {
		if got := newHydration(clock.defaults(), tc.ids).deadline.Sub(start); got != tc.want {
			t.Errorf("%d IDs: cap %v, want %v", tc.ids, got, tc.want)
		}
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	tests := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"5", 5 * time.Second},
		{" 2 ", 2 * time.Second},
		{"0", 0},
		{"-3", 0},
		{"soon", 0},
		{now.Add(7 * time.Second).Format(http.TimeFormat), 7 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
		// Large values clamp, rather than overflowing to a negative wait
		// that would slip under maxRetryAfter and retry at once.
		{"9300000000", maxRetryAfterHeader},
		{"9223372036854775807", maxRetryAfterHeader},
		{"99999999999999999999999", maxRetryAfterHeader},
		{"86400", maxRetryAfterHeader},
		{"86401", maxRetryAfterHeader},
	}
	for _, tc := range tests {
		if got := parseRetryAfter(tc.in, now); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// A 429 halves the concurrency once per window of outcomes, down to one, and
// a run of answers without one grows it back towards the ceiling.
func TestAdaptiveLimit(t *testing.T) {
	tests := []struct {
		name     string
		outcomes string // t: throttled (429), o: answered
		want     int
	}{
		{"untouched", "", 8},
		{"one 429 halves", "t", 4},
		{"a burst of 429s halves once", "tttt", 4},
		{"a window later it halves again", "tooot", 2},
		{"never below one", strings.Repeat("t", 64), 1},
		{"answers grow it back by one per window", "t" + "oooo", 5},
		{"never above the ceiling", strings.Repeat("o", 100), 8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newAdaptiveLimit(8)
			for _, c := range tc.outcomes {
				l.observe(c == 't')
			}
			if got := l.current(); got != tc.want {
				t.Errorf("limit = %d, want %d", got, tc.want)
			}
		})
	}
}

// A lowered limit holds new requests back until enough in flight finish, and a
// cancelled wait returns at once.
func TestAdaptiveLimit_AcquireRespectsTheLoweredLimit(t *testing.T) {
	l := newAdaptiveLimit(2)
	ctx := context.Background()
	if err := l.acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.acquire(ctx); err != nil {
		t.Fatal(err)
	}
	l.observe(true) // limit 1, two in flight

	got := make(chan error, 1)
	go func() { got <- l.acquire(ctx) }()
	l.release() // one in flight: still at the limit
	select {
	case err := <-got:
		t.Fatalf("acquired past the lowered limit (err %v)", err)
	case <-time.After(20 * time.Millisecond):
	}
	l.release()
	if err := <-got; err != nil {
		t.Fatal(err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.acquire(cctx); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled acquire returned %v", err)
	}
}
