package goauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/beammedown/goAuth"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func newAuth(t *testing.T, change func(*goauth.Config)) *goauth.Auth {
	t.Helper()
	cfg := goauth.Config{
		Users:      goauth.NewMemoryUserStore(),
		Key:        testKey(),
		BcryptCost: bcrypt.MinCost,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if change != nil {
		change(&cfg)
	}
	auth, err := goauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range [][3]string{{"bob", "pass:with:colons", ""}, {"admin", "wonderwall", "admin"}} {
		if err := auth.Register(t.Context(), u[0], u[1], u[2]); err != nil {
			t.Fatal(err)
		}
	}
	return auth
}

func login(t *testing.T, auth *goauth.Auth, user, pass string) string {
	t.Helper()
	signed, err := auth.Login(t.Context(), user, pass)
	if err != nil {
		t.Fatalf("login as %s: %v", user, err)
	}
	return signed
}

func do(h http.Handler, prepare func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	prepare(r)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func header(value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", value) }
}

func basic(user, pass string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, pass) }
}

func sign(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestNewRejectsBadConfig(t *testing.T) {
	users := goauth.NewMemoryUserStore()
	for name, cfg := range map[string]goauth.Config{
		"no users":          {},
		"tokens but no key": {Users: users, Tokens: goauth.NewMemoryTokenStore()},
		"negative lifetime": {Users: users, TokenLifetime: -1},
		"bcrypt cost":       {Users: users, Key: testKey(), BcryptCost: 99},
	} {
		if _, err := goauth.New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestMinimalConfig(t *testing.T) {
	auth, err := goauth.New(goauth.Config{Users: goauth.NewMemoryUserStore()})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.Register(t.Context(), "bob", "pw", ""); err != nil {
		t.Fatal(err)
	}
	token, err := auth.Verify(t.Context(), login(t, auth, "bob", "pw"))
	if err != nil || token.Username != "bob" || token.Role != goauth.DefaultRole {
		t.Errorf("got %+v, %v", token, err)
	}
}

func TestRegister(t *testing.T) {
	auth := newAuth(t, nil)
	if err := auth.Register(t.Context(), "bob", "other", "admin"); !errors.Is(err, goauth.ErrUserExists) {
		t.Errorf("duplicate: got %v", err)
	}
	for _, u := range [][2]string{{"", "pw"}, {"a:b", "pw"}, {"eve", ""}, {"eve", strings.Repeat("x", 73)}} {
		if err := auth.Register(t.Context(), u[0], u[1], ""); err == nil {
			t.Errorf("Register(%q, %d bytes): no error", u[0], len(u[1]))
		}
	}
}

func TestLoginHandler(t *testing.T) {
	auth := newAuth(t, nil)
	tests := []struct {
		name    string
		prepare func(*http.Request)
		code    int
	}{
		{"admin", basic("admin", "wonderwall"), 200},
		{"password with colons", basic("bob", "pass:with:colons"), 200},
		{"wrong password", basic("admin", "wonderwll"), 401},
		{"unknown user", basic("nobody", "x"), 401},
		{"no header", header(""), 401},
		{"scheme only", header("Basic"), 401},
		{"bearer", header("Bearer abc"), 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(auth.LoginHandler(), tt.prepare)
			if w.Code != tt.code {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tt.code)
			}
			var body struct {
				Token  string
				Code   int
				Detail string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if tt.code == 200 {
				if _, err := auth.Verify(t.Context(), body.Token); err != nil {
					t.Error(err)
				}
			} else if body.Code != tt.code || body.Detail == "" {
				t.Errorf("got error body %+v", body)
			}
		})
	}
}

func TestMiddleware(t *testing.T) {
	auth := newAuth(t, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := goauth.TokenFromContext(r.Context())
		if !ok {
			t.Error("no token in context")
		}
		io.WriteString(w, token.Username)
	})
	user := auth.RequireUser(next)
	admin := auth.RequireRole("admin", "owner")(next)

	// Tokens issued in the same second must not share an ID.
	bobToken := login(t, auth, "bob", "pass:with:colons")
	adminToken := login(t, auth, "admin", "wonderwall")

	known, err := auth.Verify(t.Context(), adminToken)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// All of these name a registered token, so only the changed part is wrong.
	claims := func(key string, value any) jwt.MapClaims {
		c := jwt.MapClaims{"iss": "goauth", "jti": known.ID, "exp": time.Now().Add(time.Hour).Unix()}
		if value == nil {
			delete(c, key)
		} else {
			c[key] = value
		}
		return c
	}
	rs := jwt.SigningMethodRS256

	tests := []struct {
		name   string
		h      http.Handler
		header string
		code   int
		body   string
	}{
		{"user", user, "Bearer " + bobToken, 200, "bob"},
		{"lowercase scheme", user, "bearer " + bobToken, 200, "bob"},
		{"admin on user route", user, "Bearer " + adminToken, 200, "admin"},
		{"admin", admin, "Bearer " + adminToken, 200, "admin"},
		{"user on admin route", admin, "Bearer " + bobToken, 403, ""},
		{"no roles", auth.RequireRole()(next), "Bearer " + adminToken, 403, ""},
		{"no header", user, "", 401, ""},
		{"scheme only", user, "Bearer", 401, ""},
		{"wrong scheme", user, "Basic " + bobToken, 401, ""},
		{"garbage", user, "Bearer abc", 401, ""},
		{"control", user, "Bearer " + sign(t, rs, testKey(), claims("iss", "goauth")), 200, "admin"},
		{"expired", user, "Bearer " + sign(t, rs, testKey(), claims("exp", time.Now().Add(-time.Minute).Unix())), 401, ""},
		{"no expiry", user, "Bearer " + sign(t, rs, testKey(), claims("exp", nil)), 401, ""},
		{"other issuer", user, "Bearer " + sign(t, rs, testKey(), claims("iss", "x")), 401, ""},
		{"unknown ID", user, "Bearer " + sign(t, rs, testKey(), claims("jti", "x")), 401, ""},
		{"other key", user, "Bearer " + sign(t, rs, otherKey, claims("iss", "goauth")), 401, ""},
		{"unsigned", user, "Bearer " + sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, claims("iss", "goauth")), 401, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(tt.h, header(tt.header))
			if w.Code != tt.code || tt.code == 200 && w.Body.String() != tt.body {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tt.code, tt.body)
			}
		})
	}
}

func TestLogoutRevokesOnlyThatToken(t *testing.T) {
	auth := newAuth(t, nil)
	first := login(t, auth, "admin", "wonderwall")
	second := login(t, auth, "admin", "wonderwall")

	if w := do(auth.LogoutHandler(), header("Bearer "+first)); w.Code != 204 {
		t.Fatalf("logout: got %d", w.Code)
	}
	if _, err := auth.Verify(t.Context(), first); !errors.Is(err, goauth.ErrInvalidToken) {
		t.Errorf("revoked token: got %v", err)
	}
	if _, err := auth.Verify(t.Context(), second); err != nil {
		t.Errorf("other token: got %v", err)
	}
}

type brokenStore struct{ goauth.TokenStore }

func (brokenStore) GetToken(context.Context, string) (goauth.Token, error) {
	return goauth.Token{}, errors.New("secret detail")
}

func TestStoreFailureIsInternalError(t *testing.T) {
	auth := newAuth(t, func(c *goauth.Config) { c.Tokens = brokenStore{goauth.NewMemoryTokenStore()} })
	w := do(auth.LogoutHandler(), header("Bearer "+login(t, auth, "admin", "wonderwall")))
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}

func TestMemoryTokenStoreDropsExpired(t *testing.T) {
	s := goauth.NewMemoryTokenStore()
	s.SaveToken(t.Context(), goauth.Token{ID: "old", ExpiresAt: time.Now().Add(-time.Second)})
	s.SaveToken(t.Context(), goauth.Token{ID: "new", ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := s.GetToken(t.Context(), "old"); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Errorf("old: got %v", err)
	}
	if _, err := s.GetToken(t.Context(), "new"); err != nil {
		t.Errorf("new: got %v", err)
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	if _, err := goauth.LoadKey(path); err == nil {
		t.Error("LoadKey of a missing file: no error")
	}
	created, err := goauth.LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := goauth.LoadOrCreateKey(path)
	if err != nil || !created.Equal(loaded) {
		t.Errorf("second call didn't load the same key: %v", err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := goauth.LoadOrCreateKey(path); err == nil {
		t.Error("broken file: no error")
	}
}

// Meaningful with -race.
func TestConcurrentUse(t *testing.T) {
	auth := newAuth(t, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signed, err := auth.Login(t.Context(), "admin", "wonderwall")
			if err != nil {
				t.Error(err)
				return
			}
			if w := do(auth.LogoutHandler(), header("Bearer "+signed)); w.Code != 204 {
				t.Errorf("got %d", w.Code)
			}
		}()
	}
	wg.Wait()
}
