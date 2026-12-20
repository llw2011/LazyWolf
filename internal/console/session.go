package console

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"sync"
	"time"
)

// Ordinary sessions live in memory. Remembered sessions persist only their
// token digests and creation times, authenticated by the admin credential.
type sessions struct {
	mu         sync.Mutex
	m          map[[32]byte]*session
	idle       time.Duration
	max        time.Duration
	cap        int
	now        func() time.Time
	dir        string
	adminHash  func() string
	credential string
}

type session struct {
	created, seen time.Time
	done          chan struct{}
	remembered    bool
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

func (s *sessions) deadlines(ss *session) (time.Time, time.Time) {
	if ss.remembered {
		end := ss.created.Add(rememberLifetime)
		return end, end
	}
	end := ss.created.Add(s.max)
	idle := ss.seen.Add(s.idle)
	if idle.After(end) {
		idle = end
	}
	return idle, end
}

func (s *sessions) expired(ss *session, now time.Time) bool {
	deadline, _ := s.deadlines(ss)
	return !now.Before(deadline)
}

// A password reset invalidates both in-memory sessions and the MAC on disk.
func (s *sessions) syncCredentialLocked() {
	credential := s.adminHash()
	if credential != s.credential {
		for key := range s.m {
			s.deleteLocked(key)
		}
		s.credential = credential
	}
}

var errCredentialChanged = errors.New("admin credential changed during login")

// Replace the old cookie and perform bounded eviction as a single operation.
// An I/O failure leaves the previous session (and its event stream) usable.
func (s *sessions) create(previous string, remember bool, verifiedHash string) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	key, _ := tokenKey(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncCredentialLocked()
	if verifiedHash == "" || verifiedHash != s.credential {
		return "", errCredentialChanged
	}
	now := s.now()
	next := maps.Clone(s.m)
	if old, ok := tokenKey(previous); ok {
		delete(next, old)
	}
	for k, ss := range next {
		if s.expired(ss, now) {
			delete(next, k)
		}
	}
	for len(next) >= s.cap {
		evictOldest(next)
	}
	next[key] = &session{created: now, seen: now, remembered: remember, done: make(chan struct{})}
	return token, s.commitLocked(next)
}

func evictOldest(entries map[[32]byte]*session) {
	var oldest [32]byte
	var seen time.Time
	for key, ss := range entries {
		if seen.IsZero() || ss.seen.Before(seen) {
			oldest, seen = key, ss.seen
		}
	}
	delete(entries, oldest)
}

func (s *sessions) commitLocked(next map[[32]byte]*session) error {
	before, after := rememberedRecords(s.m), rememberedRecords(next)
	if !maps.Equal(before, after) {
		if err := s.saveRemembered(after); err != nil {
			return err
		}
	}
	for key := range s.m {
		if next[key] == nil {
			s.deleteLocked(key)
		}
	}
	s.m = next
	return nil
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
func (s *sessions) touch(token string, allowRemembered bool) bool {
	key, ok := tokenKey(token)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncCredentialLocked()
	now := s.now()
	ss := s.m[key]
	if ss == nil || (ss.remembered && !allowRemembered) {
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
func (s *sessions) watch(key [32]byte, allowRemembered bool) (<-chan struct{}, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncCredentialLocked()
	ss := s.m[key]
	if ss == nil || (ss.remembered && !allowRemembered) {
		return nil, time.Time{}, false
	}
	if s.expired(ss, s.now()) {
		s.deleteLocked(key)
		return nil, time.Time{}, false
	}
	idle, _ := s.deadlines(ss)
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
	s.syncCredentialLocked()
	ss := s.m[key]
	if ss == nil || s.expired(ss, s.now()) {
		return time.Time{}, time.Time{}, false
	}
	idle, abs = s.deadlines(ss)
	return idle, abs, true
}

func (s *sessions) drop(token string) error {
	key, ok := tokenKey(token)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncCredentialLocked()
	next := maps.Clone(s.m)
	delete(next, key)
	return s.commitLocked(next)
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
