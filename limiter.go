package goauth

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// TooManyAttemptsError is returned instead of checking a password when there
// were too many failed attempts.
type TooManyAttemptsError struct {
	RetryAfter time.Duration
}

func (e *TooManyAttemptsError) Error() string {
	return fmt.Sprintf("goauth: too many failed attempts, retry in %s", e.RetryAfter.Round(time.Second))
}

// limiter allows max failures per key and window. Every attempt counts as a
// failure until it is refunded, so that parallel attempts can't exceed max.
type limiter struct {
	max    int // negative: unlimited
	window time.Duration

	mu        sync.Mutex
	entries   map[[sha256.Size]byte]attempts // hashed so that long keys can't fill the memory
	nextSweep time.Time
}

type attempts struct {
	count int
	reset time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, entries: make(map[[sha256.Size]byte]attempts)}
}

// take counts an attempt. The returned refund takes it back.
func (l *limiter) take(key string, now time.Time) (refund func(), err error) {
	if l.max < 0 {
		return func() {}, nil
	}
	hash := sha256.Sum256([]byte(key))

	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for k, e := range l.entries {
			if !now.Before(e.reset) {
				delete(l.entries, k)
			}
		}
		l.nextSweep = now.Add(l.window)
	}

	entry, ok := l.entries[hash]
	if !ok || !now.Before(entry.reset) {
		entry = attempts{reset: now.Add(l.window)}
	}
	if entry.count >= l.max {
		return nil, &TooManyAttemptsError{RetryAfter: entry.reset.Sub(now)}
	}
	entry.count++
	l.entries[hash] = entry

	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if e, ok := l.entries[hash]; ok && e.reset.Equal(entry.reset) {
			e.count--
			l.entries[hash] = e
		}
	}, nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientKey groups IPv6 addresses by /64, because a single client usually
// controls a whole /64.
func clientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}
