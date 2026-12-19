package osv

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nox-hq/nox-core/vulnsource"
)

// retryableError marks a failure that may not repeat: a transport error, a 5xx
// or a 429. Anything else — a 404 or other 4xx, a body that does not decode, a
// record for the wrong ID — is the source's answer, and asking again only adds
// latency.
type retryableError struct {
	err error
	// throttled is true for a 429: the upstream is alive and asking for less
	// load, which is backpressure, not an outage.
	throttled bool
	// retryAfter is the wait the upstream asked for, zero when it named none.
	retryAfter time.Duration
}

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

// retryPolicy paces repeated attempts at advisory-detail fetches.
//
// Every bound but one is per record, so a hiccup late in a large hydration is
// retried exactly like one in its first second. The phase-wide bounds exist so
// that an upstream that is down fails the hydration in bounded time instead of
// multiplying it by the retry count: the phase cap, and the dead-upstream
// streak.
type retryPolicy struct {
	// backoffs[i] is the base wait before a record's retry i+1; its length is
	// the retry count per record.
	backoffs []time.Duration
	// recordBudget caps one record's total waiting, Retry-After included.
	recordBudget time.Duration
	// maxRetryAfter is the longest Retry-After honoured. An upstream asking for
	// longer has said it will not answer within this scan.
	maxRetryAfter time.Duration
	// phaseBase and phasePerID set the hydration's overall cap: base plus
	// perID for each distinct ID, so it grows with the work a healthy upstream
	// needs time for. Past it nothing is retried and nothing new is requested.
	phaseBase, phasePerID time.Duration
	// deadAfter is how many records in a row, with no answer from the upstream
	// in between, may exhaust their retries before the upstream is taken to be
	// down: then nothing is retried and the records not yet fetched fail at
	// once. Zero disables the check.
	deadAfter int

	jitter func(time.Duration) time.Duration
	sleep  func(context.Context, time.Duration) error
	now    func() time.Time
}

// defaultRetry gives each record five retries, backing off exponentially from
// about 250ms, within 20s of waiting; it caps the whole hydration at 2m plus
// 100ms per advisory, and takes the upstream to be down after 16 records in a
// row exhaust their retries.
func defaultRetry() retryPolicy {
	return retryPolicy{
		backoffs: []time.Duration{
			250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
		},
		recordBudget:  20 * time.Second,
		maxRetryAfter: 15 * time.Second,
		phaseBase:     2 * time.Minute,
		phasePerID:    100 * time.Millisecond,
		deadAfter:     2 * hydrateConcurrency,
		jitter: func(d time.Duration) time.Duration {
			// Spread by +/-25% so concurrent fetches that failed together
			// do not retry together.
			return d - d/4 + rand.N(d/2+1) //nolint:gosec // jitter, not security
		},
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		now: time.Now,
	}
}

func (p retryPolicy) orDefault() retryPolicy {
	if p.now == nil {
		return defaultRetry()
	}
	return p
}

// errUpstreamDown and errPhaseCap explain a record that was never requested.
var (
	errUpstreamDown = errors.New("advisory detail upstream is not answering; not requested")
	errPhaseCap     = errors.New("advisory detail hydration ran past its time cap; not requested")
)

// hydration is the state one detail-fetching phase shares across its records:
// its deadline, its concurrency, and whether the upstream still answers.
type hydration struct {
	rp       retryPolicy
	deadline time.Time
	limit    *adaptiveLimit

	mu     sync.Mutex
	streak int
	down   bool
}

func newHydration(rp retryPolicy, ids int) *hydration {
	return &hydration{
		rp:       rp,
		deadline: rp.now().Add(rp.phaseBase + time.Duration(ids)*rp.phasePerID),
		limit:    newAdaptiveLimit(hydrateConcurrency),
	}
}

// fetch fetches one advisory, retrying a retryable failure within the record's
// own attempts and wait budget, the Retry-After the upstream asked for, and the
// phase's bounds. A cancelled context stops it at once and returns the
// context's error.
func (h *hydration) fetch(ctx context.Context, client *http.Client, baseURL, id string) (vulnsource.Record, error) {
	if err := h.mayStart(); err != nil {
		return vulnsource.Record{}, err
	}
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		rec, err := fetchVulnDetail(ctx, client, baseURL, id)
		if err == nil {
			h.limit.observe(false)
			h.answered()
			return rec, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return vulnsource.Record{}, cerr
		}
		var re retryableError
		if !errors.As(err, &re) {
			// The upstream answered; the answer is just not a record.
			h.limit.observe(false)
			h.answered()
			return vulnsource.Record{}, err
		}
		h.limit.observe(re.throttled)
		wait, ok := h.nextWait(attempt, waited, re.retryAfter)
		if !ok {
			h.exhausted()
			return vulnsource.Record{}, err
		}
		if serr := h.rp.sleep(ctx, wait); serr != nil {
			return vulnsource.Record{}, serr
		}
		waited += wait
	}
}

// mayStart refuses a record the phase can no longer afford to request.
func (h *hydration) mayStart() error {
	h.mu.Lock()
	down := h.down
	h.mu.Unlock()
	if down {
		return errUpstreamDown
	}
	if !h.rp.now().Before(h.deadline) {
		return errPhaseCap
	}
	return nil
}

// nextWait is the wait before retry attempt+1, or false when the record has no
// retry left: its attempts or wait budget are spent, the upstream asked for a
// longer pause than this scan will honour, the phase would run past its cap, or
// the upstream has been taken to be down.
func (h *hydration) nextWait(attempt int, waited, retryAfter time.Duration) (time.Duration, bool) {
	if attempt >= len(h.rp.backoffs) || retryAfter > h.rp.maxRetryAfter {
		return 0, false
	}
	h.mu.Lock()
	down := h.down
	h.mu.Unlock()
	if down {
		return 0, false
	}
	wait := max(h.rp.jitter(h.rp.backoffs[attempt]), retryAfter)
	if waited+wait > h.rp.recordBudget || h.rp.now().Add(wait).After(h.deadline) {
		return 0, false
	}
	return wait, true
}

// answered records that the upstream gave an answer, which proves it is up.
func (h *hydration) answered() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.streak = 0
}

// exhausted records a record that ran out of retries without an answer.
func (h *hydration) exhausted() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.streak++
	if h.rp.deadAfter > 0 && h.streak >= h.rp.deadAfter {
		h.down = true
	}
}

// isDown reports whether the phase took the upstream to be down.
func (h *hydration) isDown() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.down
}

// parseRetryAfter reads a Retry-After header, in delay-seconds or as an
// HTTP-date, as a wait from now. A missing, malformed or past value is zero.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// adaptiveLimit bounds in-flight detail fetches, and adapts the bound to the
// upstream's backpressure: a 429 halves it, down to one, and a run of answers
// without one grows it back by one, up to its ceiling (AIMD). Several requests
// in flight can be refused by one rate-limit window, so it halves at most once
// per window's worth of outcomes. Waiters are served in order, one per free
// slot, so a release wakes one goroutine, not every one waiting.
type adaptiveLimit struct {
	mu       sync.Mutex
	ceiling  int
	limit    int
	inflight int
	okRun    int
	sinceCut int
	waiters  []chan struct{}
}

func newAdaptiveLimit(ceiling int) *adaptiveLimit {
	return &adaptiveLimit{ceiling: ceiling, limit: ceiling, sinceCut: ceiling}
}

// acquire waits for a slot, or for ctx to end.
func (l *adaptiveLimit) acquire(ctx context.Context) error {
	l.mu.Lock()
	if l.inflight < l.limit && len(l.waiters) == 0 {
		l.inflight++
		l.mu.Unlock()
		return nil
	}
	granted := make(chan struct{})
	l.waiters = append(l.waiters, granted)
	l.mu.Unlock()

	select {
	case <-granted:
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, w := range l.waiters {
			if w == granted {
				l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
				return ctx.Err()
			}
		}
		// The slot was handed over as ctx ended: give it back.
		l.inflight--
		l.grant()
		return ctx.Err()
	}
}

func (l *adaptiveLimit) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inflight--
	l.grant()
}

// observe records one request's outcome: throttled when it was a 429.
func (l *adaptiveLimit) observe(throttled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sinceCut++
	if throttled {
		l.okRun = 0
		if l.sinceCut >= l.limit && l.limit > 1 {
			l.limit = max(1, l.limit/2)
			l.sinceCut = 0
		}
		return
	}
	l.okRun++
	if l.okRun >= l.limit && l.limit < l.ceiling {
		l.limit++
		l.okRun = 0
		l.grant()
	}
}

// current reports the limit now in force.
func (l *adaptiveLimit) current() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limit
}

// grant hands free slots to waiters, oldest first. l.mu must be held.
func (l *adaptiveLimit) grant() {
	for l.inflight < l.limit && len(l.waiters) > 0 {
		w := l.waiters[0]
		l.waiters = l.waiters[1:]
		l.inflight++
		close(w)
	}
}
