package goauth_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	goauth "github.com/beammedown/goAuth"
)

func wantVerify(t *testing.T, auth *goauth.Auth, signed string, want error) {
	t.Helper()
	if _, err := auth.Verify(t.Context(), signed); !errors.Is(err, want) {
		t.Errorf("Verify: got %v, want %v", err, want)
	}
}

func TestRevokingChanges(t *testing.T) {
	for name, change := range map[string]func(*goauth.Auth) error{
		"ChangePassword": func(a *goauth.Auth) error {
			return a.ChangePassword(t.Context(), "bob", "pass:with:colons", "new")
		},
		"SetPassword": func(a *goauth.Auth) error { return a.SetPassword(t.Context(), "bob", "new") },
		"RevokeAll":   func(a *goauth.Auth) error { return a.RevokeAll(t.Context(), "bob") },
		"DeleteUser and register again": func(a *goauth.Auth) error {
			return errors.Join(a.DeleteUser(t.Context(), "bob"), a.Register(t.Context(), "bob", "new", ""))
		},
	} {
		t.Run(name, func(t *testing.T) {
			auth := newAuth(t, nil)
			first := login(t, auth, "bob", "pass:with:colons")
			second := login(t, auth, "bob", "pass:with:colons")
			admin := login(t, auth, "admin", "wonderwall")
			if err := change(auth); err != nil {
				t.Fatal(err)
			}
			wantVerify(t, auth, first, goauth.ErrInvalidToken)
			wantVerify(t, auth, second, goauth.ErrInvalidToken)
			wantVerify(t, auth, admin, nil)

			password := "new"
			if name == "RevokeAll" {
				password = "pass:with:colons"
			} else if _, err := auth.Login(t.Context(), "bob", "pass:with:colons"); !errors.Is(err, goauth.ErrInvalidCredentials) {
				t.Errorf("old password: got %v", err)
			}
			wantVerify(t, auth, login(t, auth, "bob", password), nil)
		})
	}
}

func TestDeletedUser(t *testing.T) {
	auth := newAuth(t, nil)
	signed := login(t, auth, "bob", "pass:with:colons")
	if err := auth.DeleteUser(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	wantVerify(t, auth, signed, goauth.ErrInvalidToken)
	if _, err := auth.Login(t.Context(), "bob", "pass:with:colons"); !errors.Is(err, goauth.ErrInvalidCredentials) {
		t.Errorf("login: got %v", err)
	}
	for name, err := range map[string]error{
		"DeleteUser":  auth.DeleteUser(t.Context(), "bob"),
		"SetPassword": auth.SetPassword(t.Context(), "bob", "x"),
		"SetRole":     auth.SetRole(t.Context(), "bob", "x"),
		"RevokeAll":   auth.RevokeAll(t.Context(), "bob"),
	} {
		if !errors.Is(err, goauth.ErrUserNotFound) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestSetRoleAppliesToExistingTokens(t *testing.T) {
	auth := newAuth(t, nil)
	h := auth.RequireRole("admin")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	bob := header("Bearer " + login(t, auth, "bob", "pass:with:colons"))

	for _, step := range []struct {
		role string
		code int
	}{{"user", 403}, {"admin", 200}, {"user", 403}} {
		if err := auth.SetRole(t.Context(), "bob", step.role); err != nil {
			t.Fatal(err)
		}
		if w := do(h, bob); w.Code != step.code {
			t.Errorf("as %s: got %d, want %d", step.role, w.Code, step.code)
		}
	}
	if err := auth.SetRole(t.Context(), "bob", ""); err == nil {
		t.Error("empty role: no error")
	}
}

func TestChangePasswordHandler(t *testing.T) {
	auth := newAuth(t, nil)
	signed := login(t, auth, "bob", "pass:with:colons")
	send := func(body string) (int, string) {
		w := do(auth.ChangePasswordHandler(), func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+signed)
			r.Body = io.NopCloser(strings.NewReader(body))
		})
		var res struct{ Token string }
		json.Unmarshal(w.Body.Bytes(), &res)
		return w.Code, res.Token
	}

	for body, want := range map[string]int{
		"":                                    400,
		"x":                                   400,
		`{"old_password":"pass:with:colons"}`: 400,
		`{"old_password":"pass:with:colons","new_password":"` + strings.Repeat("x", 73) + `"}`: 400,
		`{"old_password":"wrong","new_password":"new"}`:                                        403,
		`{"old_password":"` + strings.Repeat("x", 5000) + `","new_password":"new"}`:            400,
	} {
		if code, _ := send(body); code != want {
			t.Errorf("%.60s: got %d, want %d", body, code, want)
		}
	}
	wantVerify(t, auth, signed, nil)

	code, fresh := send(`{"old_password":"pass:with:colons","new_password":"new"}`)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	wantVerify(t, auth, signed, goauth.ErrInvalidToken)
	wantVerify(t, auth, fresh, nil)
	login(t, auth, "bob", "new")
}

func TestLogoutAllHandler(t *testing.T) {
	auth := newAuth(t, nil)
	first, second := login(t, auth, "admin", "wonderwall"), login(t, auth, "admin", "wonderwall")
	if w := do(auth.LogoutAllHandler(), header("Bearer "+first)); w.Code != 204 {
		t.Fatalf("got %d", w.Code)
	}
	wantVerify(t, auth, first, goauth.ErrInvalidToken)
	wantVerify(t, auth, second, goauth.ErrInvalidToken)
}

func from(ip, user, pass string) func(*http.Request) {
	return func(r *http.Request) {
		r.RemoteAddr = ip + ":1234"
		r.SetBasicAuth(user, pass)
	}
}

func TestClientLimit(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) { c.MaxFailuresPerClient = 3 })
	h := auth.LoginHandler()

	// Successful logins don't use up the limit, nor do they reset it.
	for range 5 {
		if w := do(h, from("192.0.2.1", "admin", "wonderwall")); w.Code != 200 {
			t.Fatalf("got %d", w.Code)
		}
	}
	for _, user := range []string{"admin", "bob", "nobody"} {
		if w := do(h, from("192.0.2.1", user, "wrong")); w.Code != 401 {
			t.Fatalf("got %d", w.Code)
		}
	}
	w := do(h, from("192.0.2.1", "admin", "wonderwall"))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Errorf("limited client: got %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := do(h, from("192.0.2.2", "admin", "wonderwall")); w.Code != 200 {
		t.Errorf("other client: got %d", w.Code)
	}
}

func TestClientIPConfig(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) {
		c.MaxFailuresPerClient = 1
		c.ClientIP = func(r *http.Request) string { return r.Header.Get("X-Real-IP") }
	})
	for ip, want := range map[string]int{"192.0.2.1": 401, "192.0.2.2": 401} {
		w := do(auth.LoginHandler(), func(r *http.Request) {
			r.SetBasicAuth("bob", "wrong")
			r.Header.Set("X-Real-IP", ip)
		})
		if w.Code != want {
			t.Errorf("%s: got %d", ip, w.Code)
		}
	}
}

func TestUserLimit(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) { c.MaxFailuresPerUser = 2 })
	bob := login(t, auth, "bob", "pass:with:colons")
	var limited *goauth.TooManyAttemptsError
	for _, user := range []string{"bob", "nobody"} { // must not reveal who exists
		if _, err := auth.Login(t.Context(), user, "wrong"); !errors.Is(err, goauth.ErrInvalidCredentials) {
			t.Errorf("%s: got %v", user, err)
		}
		// Changing the password must not be a way around the limit.
		if err := auth.ChangePassword(t.Context(), user, "wrong", "new"); !errors.Is(err, goauth.ErrInvalidCredentials) {
			t.Errorf("%s: got %v", user, err)
		}
		if _, err := auth.Login(t.Context(), user, "pass:with:colons"); !errors.As(err, &limited) {
			t.Errorf("%s: got %v", user, err)
		}
	}
	wantVerify(t, auth, bob, nil)
	login(t, auth, "admin", "wonderwall")
}

func TestLimitHoldsForParallelAttempts(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) { c.MaxFailuresPerUser = 3 })
	var checked atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := auth.Login(t.Context(), "bob", "wrong"); errors.Is(err, goauth.ErrInvalidCredentials) {
				checked.Add(1)
			}
		}()
	}
	wg.Wait()
	if checked.Load() != 3 {
		t.Errorf("%d passwords were checked, want 3", checked.Load())
	}
}

func TestUnlimited(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) { c.MaxFailuresPerClient, c.MaxFailuresPerUser = -1, -1 })
	for range 150 {
		if w := do(auth.LoginHandler(), basic("bob", "wrong")); w.Code != 401 {
			t.Fatalf("got %d", w.Code)
		}
	}
}
