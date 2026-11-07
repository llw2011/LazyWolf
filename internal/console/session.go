package console

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// sessions are server-side and in memory only: a restart logs everyone
// out. The client holds a random 32-byte token; the server keeps only its
// SHA-256, so the map lookup never compares raw tokens and a memory dump
// of the table does not yield usable cookies.
type sessions struct {
	mu   sync.Mutex
	m    map[[32]byte]*session
	idle time.Duration
	max  time.Duration
	cap  int
	now  func() time.Time
}

type session struct {
	created, seen time.Time
	done          chan struct{}
}

// deleteLocked invalidates existing streaming requests as well as future
// requests. It is always called with s.mu held.
func (s *sessions) deleteLocked(key [32]byte) {
	if ss := s.m[key]; ss != nil {
		delete(s.m, key)
		close(ss.done)
	}
}

func newSessions(idle, max time.Duration, capacity int, now func() time.Time) *sessions {
	return &sessions{m: map[[32]byte]*session{}, idle: idle, max: max, cap: capacity, now: now}
}

func (s *sessions) expired(ss *session, now time.Time) bool {
	return now.Sub(ss.seen) >= s.idle || now.Sub(ss.created) >= s.max
}

// create starts a session and returns its token (base64url, 43 chars).
func (s *sessions) create() string {
	var tok [32]byte
	if _, err := rand.Read(tok[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	enc := tokenEncoding.EncodeToString(tok[:])
	key := sha256.Sum256(tok[:])
	clear(tok[:])
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, ss := range s.m { // prune on login only: no background timers
		if s.expired(ss, now) {
			s.deleteLocked(k)
		}
	}
	for len(s.m) >= s.cap { // evict the least recently used
		var oldest [32]byte
		var t time.Time
		for k, ss := range s.m {
			if t.IsZero() || ss.seen.Before(t) {
				oldest, t = k, ss.seen
			}
		}
		s.deleteLocked(oldest)
	}
	s.m[key] = &session{created: now, seen: now, done: make(chan struct{})}
	return enc
}

// tokenEncoding is the one encoding of every random token the console
// issues or accepts (session cookies and claim links): base64url without
// padding, decoded strictly (non-zero trailing bits are an error), so
// each token has exactly one valid spelling.
var tokenEncoding = base64.RawURLEncoding.Strict()

func tokenKey(token string) ([32]byte, bool) {
	var raw [32]byte
	if len(token) != tokenEncoding.EncodedLen(len(raw)) {
		return [32]byte{}, false
	}
	// Strict: only the canonical spelling (the one create issues) is
	// accepted. The last of the 43 characters carries 2 unused bits; the
	// lenient decoder ignores them, so 4 spellings would name one session.
	n, err := tokenEncoding.Decode(raw[:], []byte(token))
	if err != nil || n != len(raw) {
		clear(raw[:])
		return [32]byte{}, false
	}
	key := sha256.Sum256(raw[:])
	clear(raw[:])
	return key, true
}

// touch validates a token and refreshes its idle timer. Expired sessions
// are removed.
func (s *sessions) touch(token string) bool {
	key, ok := tokenKey(token)
	if !ok {
		return false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.m[key]
	if ss == nil {
		return false
	}
	if s.expired(ss, now) {
		s.deleteLocked(key)
		return false
	}
	ss.seen = now
	return true
}

// watch validates without touching the idle timer. It returns the same
// close-only channel throughout the session and its next expiry deadline.
func (s *sessions) watch(key [32]byte) (<-chan struct{}, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.m[key]
	if ss == nil {
		return nil, time.Time{}, false
	}
	if s.expired(ss, s.now()) {
		s.deleteLocked(key)
		return nil, time.Time{}, false
	}
	idle, abs := ss.seen.Add(s.idle), ss.created.Add(s.max)
	if abs.Before(idle) {
		idle = abs
	}
	return ss.done, idle, true
}

// expiry returns when the session ends if left idle, and at the latest.
func (s *sessions) expiry(token string) (idle, abs time.Time, ok bool) {
	key, ok := tokenKey(token)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.m[key]
	if ss == nil {
		return time.Time{}, time.Time{}, false
	}
	abs = ss.created.Add(s.max)
	idle = ss.seen.Add(s.idle)
	if idle.After(abs) {
		idle = abs
	}
	return idle, abs, true
}

func (s *sessions) drop(token string) {
	if key, ok := tokenKey(token); ok {
		s.mu.Lock()
		s.deleteLocked(key)
		s.mu.Unlock()
	}
}

func (s *sessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// LoginLimits configure per-source-IP login failure limiting.
type LoginLimits struct {
	FreeFailures int           // failures allowed before a lockout
	BaseLock     time.Duration // first lockout; doubles with each further lockout
	MaxLock      time.Duration
	Forget       time.Duration // an address idle this long starts over
}

// DefaultLoginLimits: 5 failures, then 1 min, 2, 4, 8, 15 min lockouts.
var DefaultLoginLimits = LoginLimits{FreeFailures: 5, BaseLock: time.Minute, MaxLock: 15 * time.Minute, Forget: 24 * time.Hour}

// loginLimiter admits login attempts. An attempt is reserved (admit)
// before any password work and settled (release) afterwards, both under
// one mutex, so concurrent requests cannot all pass the check and then
// fail together: per address, in-flight attempts plus failures never
// exceed FreeFailures, and across addresses at most maxPending attempts
// are outstanding. Nothing waits here; refusals are immediate.
type loginLimiter struct {
	mu         sync.Mutex
	lim        LoginLimits
	maxPending int
	pending    int
	lastFull   time.Time // last "too many pending logins" warning
	m          map[string]*ipState
}

type ipState struct {
	fails    int // settled failures since the last lockout or success
	inflight int // admitted, not yet settled
	locks    int // lockouts so far (sets the next duration)
	until    time.Time
	last     time.Time
}

const maxTrackedIPs = 4096

func newLoginLimiter(l LoginLimits, maxPending int) *loginLimiter {
	return &loginLimiter{lim: l, maxPending: maxPending, m: map[string]*ipState{}}
}

// get returns ip's state, starting over if it has been idle for Forget.
// Entries with attempts in flight are never dropped.
func (l *loginLimiter) get(ip string, now time.Time) *ipState {
	st := l.m[ip]
	if st != nil && st.inflight == 0 && now.Sub(st.last) >= l.lim.Forget && !now.Before(st.until) {
		st = nil
	}
	if st == nil {
		if len(l.m) >= maxTrackedIPs {
			for k, o := range l.m {
				if o.inflight == 0 && !now.Before(o.until) {
					delete(l.m, k)
				}
			}
		}
		st = &ipState{}
		l.m[ip] = st
	}
	return st
}

type admitResult int

const (
	admitOK     admitResult = iota
	admitLocked             // ip is locked out
	admitBusy               // ip already has its remaining attempts in flight
	admitFull               // too many logins pending overall
)

// admit reserves one login attempt for ip. On admitOK the caller must
// call release exactly once. Otherwise wait is a Retry-After hint and
// warn is set when a "too many pending logins" WARN is due (at most one
// a minute).
func (l *loginLimiter) admit(ip string, now time.Time) (res admitResult, wait time.Duration, warn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st := l.m[ip]; st != nil && now.Before(st.until) {
		return admitLocked, st.until.Sub(now), false
	}
	if l.pending >= l.maxPending {
		warn = l.lastFull.IsZero() || now.Sub(l.lastFull) >= time.Minute
		if warn {
			l.lastFull = now
		}
		return admitFull, time.Second, warn
	}
	st := l.get(ip, now)
	if st.inflight+st.fails >= l.lim.FreeFailures {
		return admitBusy, time.Second, false
	}
	st.inflight++
	st.last = now
	l.pending++
	return admitOK, 0, false
}

type outcome int

const (
	outcomeNone outcome = iota // no password check happened (no slot, error, gone)
	outcomeFail
	outcomeOK
)

// release settles an attempt admitted by admit. A failure may start a
// lockout: it returns that lockout (0 if none) and the failure count it
// ended. A success clears the address's failures and lockout history.
func (l *loginLimiter) release(ip string, now time.Time, out outcome) (lock time.Duration, fails int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending--
	st := l.m[ip]
	if st == nil { // cannot happen: entries with attempts in flight are kept
		return 0, 0
	}
	st.inflight--
	switch out {
	case outcomeOK:
		st.fails, st.locks, st.until = 0, 0, time.Time{}
		if st.inflight == 0 {
			delete(l.m, ip)
		}
	case outcomeFail:
		st.last = now
		st.fails++
		fails = st.fails
		if st.fails < l.lim.FreeFailures {
			return 0, fails
		}
		// fails+inflight never exceeds FreeFailures, so nothing from this
		// address is still in flight when its lockout starts.
		lock = l.lim.BaseLock
		for i := 0; i < st.locks && lock < l.lim.MaxLock; i++ {
			lock *= 2
		}
		lock = min(lock, l.lim.MaxLock)
		st.locks++
		st.fails = 0
		st.until = now.Add(lock)
	}
	return lock, fails
}

// inFlight reports the attempts currently admitted (for tests).
func (l *loginLimiter) inFlight() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pending
}
