package goauth

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	now := time.Now()

	refund, err := l.take("a", now)
	if err != nil {
		t.Fatal(err)
	}
	refund()
	for range 2 {
		if _, err := l.take("a", now); err != nil {
			t.Fatal(err)
		}
	}
	_, err = l.take("a", now.Add(20*time.Second))
	var limited *TooManyAttemptsError
	if !errors.As(err, &limited) || limited.RetryAfter != 40*time.Second {
		t.Errorf("third attempt: got %v", err)
	}
	if _, err := l.take("b", now); err != nil {
		t.Errorf("other key: got %v", err)
	}
	if _, err := l.take("a", now.Add(time.Minute)); err != nil {
		t.Errorf("next window: got %v", err)
	}
	refund() // from the previous window, must not affect the current one
	if _, err := l.take("a", now.Add(time.Minute)); err != nil {
		t.Error(err)
	}
	if _, err := l.take("a", now.Add(time.Minute)); err == nil {
		t.Error("stale refund was applied")
	}
}

func TestLimiterForgetsOldKeys(t *testing.T) {
	l := newLimiter(1, time.Minute)
	now := time.Now()
	for i := range 100 {
		l.take(strconv.Itoa(i), now)
	}
	l.take("x", now.Add(time.Minute))
	if len(l.entries) != 1 {
		t.Errorf("%d entries left", len(l.entries))
	}
}

func TestClientKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.1":           "192.0.2.1",
		"::ffff:192.0.2.1":    "192.0.2.1",
		"2001:db8:1:2:3::4":   "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::": "2001:db8:1:2::/64",
		"fe80::1%eth0":        "fe80::/64",
		"something":           "something",
	} {
		if got := clientKey(ip); got != want {
			t.Errorf("clientKey(%q) = %q, want %q", ip, got, want)
		}
	}
}
