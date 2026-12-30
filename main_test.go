package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"beammedown/goAuth/logic"

	"github.com/golang-jwt/jwt/v5"
)

// newTestServer runs in a temp dir with its own keys and database.
func newTestServer(t *testing.T) (http.Handler, *rsa.PrivateKey) {
	t.Helper()
	t.Chdir(t.TempDir())

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, "private.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	writePEM(t, "public.pem", "PUBLIC KEY", pub)

	t.Setenv("DEFAULT_USER", "bob")
	t.Setenv("DEFAULT_PASSWORD", "pass:with:colons")
	t.Setenv("DEFAULT_ROLE", "user")
	t.Setenv("DEFAULT_ADMIN_USER", "admin")
	t.Setenv("DEFAULT_ADMIN_PASSWORD", "wonderwall")
	t.Setenv("DEFAULT_ADMIN_ROLE", "admin")

	app := &logic.App{}
	if err := app.InitDB(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.DB.Close() })
	return newRouter(app), key
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func do(h http.Handler, method, path string, prepare func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if prepare != nil {
		prepare(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func basic(user, pass string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, pass) }
}

func header(value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", value) }
}

func login(t *testing.T, h http.Handler, user, pass string) string {
	t.Helper()
	w := do(h, http.MethodPost, "/api/v1/auth/login", basic(user, pass))
	var body struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || body.Token == "" {
		t.Fatalf("login as %s: got %d %s", user, w.Code, w.Body)
	}
	return body.Token
}

func TestLogin(t *testing.T) {
	h, _ := newTestServer(t)
	login(t, h, "admin", "wonderwall")
	login(t, h, "bob", "pass:with:colons")

	tests := []struct {
		name    string
		method  string
		prepare func(*http.Request)
		code    int
		body    string
	}{
		{"GET", http.MethodGet, basic("admin", "wonderwall"), 405, ""},
		{"wrong password", http.MethodPost, basic("admin", "wonderwll"), 400, `{"code":400,"detail":"Login Failed"}`},
		{"unknown user", http.MethodPost, basic("nobody", "x"), 400, `{"code":400,"detail":"Login Failed"}`},
		{"no header", http.MethodPost, nil, 400, `{"code":400,"detail":"No Auth Provided"}`},
		{"scheme only", http.MethodPost, header("Basic"), 400, `{"code":400,"detail":"Bad Auth Header"}`},
		{"no scheme", http.MethodPost, header("YWRtaW46d29uZGVyd2FsbA=="), 400, `{"code":400,"detail":"Bad Auth Header"}`},
		{"bearer", http.MethodPost, header("Bearer abc"), 400, `{"code":400,"detail":"Bad Auth Header"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := do(h, tt.method, "/api/v1/auth/login", tt.prepare)
			if w.Code != tt.code || w.Body.String() != tt.body {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tt.code, tt.body)
			}
		})
	}
}

func TestLoginSQLInjection(t *testing.T) {
	h, _ := newTestServer(t)
	do(h, http.MethodPost, "/api/v1/auth/login",
		basic("x'; UPDATE Users SET password='own' WHERE username='admin'; SELECT * FROM Users WHERE username='x", "x"))
	login(t, h, "admin", "wonderwall")
}

func TestProtectedRoutes(t *testing.T) {
	h, key := newTestServer(t)
	// Logging in back to back also covers that tokens issued within the same
	// second don't share an ID, which used to give bob the admin's role.
	bob := login(t, h, "bob", "pass:with:colons")
	admin := login(t, h, "admin", "wonderwall")

	expired, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"exp": time.Now().Add(-time.Minute).Unix(), "jti": "x",
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	unregistered, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"jti": "x"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, path, auth string
		code             int
	}{
		{"user", "/api/v1/poster", "Bearer " + bob, 200},
		{"admin on user route", "/api/v1/poster", "Bearer " + admin, 200},
		{"admin", "/api/v1/manage/is", "Bearer " + admin, 200},
		{"user on admin route", "/api/v1/manage/is", "Bearer " + bob, 401},
		{"no header", "/api/v1/poster", "", 400},
		{"scheme only", "/api/v1/poster", "Bearer", 400},
		{"wrong scheme", "/api/v1/poster", "Basic " + bob, 400},
		{"garbage", "/api/v1/poster", "Bearer abc", 400},
		{"tampered", "/api/v1/poster", "Bearer x" + bob, 400},
		{"expired", "/api/v1/poster", "Bearer " + expired, 400},
		{"valid signature but unregistered", "/api/v1/poster", "Bearer " + unregistered, 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := do(h, http.MethodPost, tt.path, header(tt.auth)); w.Code != tt.code {
				t.Errorf("got %d %s, want %d", w.Code, w.Body, tt.code)
			}
		})
	}
}

func TestBlacklistRevokesOnlyThatToken(t *testing.T) {
	h, _ := newTestServer(t)
	first := login(t, h, "admin", "wonderwall")
	second := login(t, h, "admin", "wonderwall")

	if w := do(h, http.MethodPost, "/api/v1/blacklist", header("Bearer "+first)); w.Code != 200 {
		t.Fatalf("blacklist: got %d", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/v1/poster", header("Bearer "+first)); w.Code != 401 {
		t.Errorf("revoked token: got %d, want 401", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/v1/poster", header("Bearer "+second)); w.Code != 200 {
		t.Errorf("other token: got %d, want 200", w.Code)
	}
}

// Meaningful with -race.
func TestConcurrentLogins(t *testing.T) {
	h, _ := newTestServer(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := do(h, http.MethodPost, "/api/v1/auth/login", basic("admin", "wonderwall")); w.Code != 200 {
				t.Errorf("got %d %s", w.Code, w.Body)
			}
		}()
	}
	wg.Wait()
}

func TestFoo(t *testing.T) {
	w := httptest.NewRecorder()
	fooHandler(w, httptest.NewRequest(http.MethodGet, "/foo", nil))
	if got := w.Body.String(); got != "Homepage Endpoint" {
		t.Errorf("/foo = %q", got)
	}
}
