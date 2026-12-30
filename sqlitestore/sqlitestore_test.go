package sqlitestore_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	goauth "github.com/beammedown/goAuth"
	"github.com/beammedown/goAuth/sqlitestore"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

func open(t *testing.T, path string) (*sqlitestore.Store, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := sqlitestore.New(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return store, db
}

func TestSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	start := func() (*goauth.Auth, *sql.DB) {
		store, db := open(t, filepath.Join(dir, "db.sqlite3"))
		key, err := goauth.LoadOrCreateKey(filepath.Join(dir, "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		auth, err := goauth.New(goauth.Config{Users: store, Tokens: store, Key: key, BcryptCost: bcrypt.MinCost})
		if err != nil {
			t.Fatal(err)
		}
		return auth, db
	}

	auth, db := start()
	if err := auth.Register(t.Context(), "admin", "wonderwall", "admin"); err != nil {
		t.Fatal(err)
	}
	signed, err := auth.Login(t.Context(), "admin", "wonderwall")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	auth, _ = start()
	token, err := auth.Verify(t.Context(), signed)
	if err != nil || token.Username != "admin" || token.Role != "admin" {
		t.Fatalf("got %+v, %v", token, err)
	}
	if err := auth.Register(t.Context(), "admin", "other", ""); !errors.Is(err, goauth.ErrUserExists) {
		t.Errorf("duplicate: got %v", err)
	}
	if err := auth.Revoke(t.Context(), token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Verify(t.Context(), signed); !errors.Is(err, goauth.ErrInvalidToken) {
		t.Errorf("revoked: got %v", err)
	}
}

func TestSQLInjection(t *testing.T) {
	store, _ := open(t, filepath.Join(t.TempDir(), "db.sqlite3"))
	want := goauth.User{Username: "admin", PasswordHash: "hash", Role: "admin"}
	if err := store.CreateUser(t.Context(), want); err != nil {
		t.Fatal(err)
	}
	_, err := store.GetUser(t.Context(), "x'; UPDATE goauth_users SET password_hash='own'; SELECT * FROM goauth_users WHERE username='admin")
	if !errors.Is(err, goauth.ErrUserNotFound) {
		t.Errorf("got %v", err)
	}
	if got, err := store.GetUser(t.Context(), "admin"); err != nil || got != want {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestDropsExpiredAndConcurrentSaves(t *testing.T) {
	store, _ := open(t, filepath.Join(t.TempDir(), "db.sqlite3"))
	if err := store.SaveToken(t.Context(), goauth.Token{ID: "old", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token := goauth.Token{ID: string(rune('a' + i)), ExpiresAt: time.Now().Add(time.Hour)}
			if err := store.SaveToken(t.Context(), token); err != nil {
				t.Error(err)
			}
			if _, err := store.GetToken(t.Context(), token.ID); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := store.GetToken(t.Context(), "old"); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Errorf("old: got %v", err)
	}
}

func TestUpdateAndDeleteUser(t *testing.T) {
	store, _ := open(t, filepath.Join(t.TempDir(), "db.sqlite3"))
	want := goauth.User{Username: "bob", PasswordHash: "hash", Role: "user", Generation: "1"}
	if err := store.CreateUser(t.Context(), want); err != nil {
		t.Fatal(err)
	}
	check := func(update goauth.UserUpdate) {
		t.Helper()
		if err := store.UpdateUser(t.Context(), "bob", update); err != nil {
			t.Fatal(err)
		}
		if got, err := store.GetUser(t.Context(), "bob"); err != nil || got != want {
			t.Errorf("got %+v, %v, want %+v", got, err, want)
		}
	}
	want.Role = "admin"
	check(goauth.UserUpdate{Role: "admin"})
	want.PasswordHash, want.Generation = "hash2", "2"
	check(goauth.UserUpdate{PasswordHash: "hash2", Generation: "2"})
	check(goauth.UserUpdate{})

	if err := store.DeleteUser(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteUser(t.Context(), "bob"); !errors.Is(err, goauth.ErrUserNotFound) {
		t.Errorf("DeleteUser: got %v", err)
	}
	if err := store.UpdateUser(t.Context(), "bob", goauth.UserUpdate{Role: "x"}); !errors.Is(err, goauth.ErrUserNotFound) {
		t.Errorf("UpdateUser: got %v", err)
	}
}
