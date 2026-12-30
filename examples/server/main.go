// Command server is a small API protected by goauth. Users, tokens and the
// signing key survive restarts.
//
// It reads DEFAULT_USER, DEFAULT_PASSWORD, DEFAULT_ROLE and the same variables
// prefixed with DEFAULT_ADMIN from the environment or a .env file.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"

	goauth "github.com/beammedown/goAuth"
	"github.com/beammedown/goAuth/sqlitestore"

	"github.com/joho/godotenv"
	_ "modernc.org/sqlite"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	if err := godotenv.Load(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("loading .env: %w", err)
	}

	db, err := sql.Open("sqlite", "file:db.sqlite3?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := sqlitestore.New(ctx, db)
	if err != nil {
		return err
	}
	key, err := goauth.LoadOrCreateKey("private.pem")
	if err != nil {
		return err
	}
	auth, err := goauth.New(goauth.Config{Users: store, Tokens: store, Key: key})
	if err != nil {
		return err
	}

	for _, prefix := range []string{"DEFAULT", "DEFAULT_ADMIN"} {
		err := auth.Register(ctx, os.Getenv(prefix+"_USER"), os.Getenv(prefix+"_PASSWORD"), os.Getenv(prefix+"_ROLE"))
		if err != nil && !errors.Is(err, goauth.ErrUserExists) {
			return fmt.Errorf("registering %s_USER: %w", prefix, err)
		}
	}

	log.Print("Listening on :8001")
	return http.ListenAndServe(":8001", routes(auth))
}

func routes(auth *goauth.Auth) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /foo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Homepage Endpoint")
	})
	mux.Handle("POST /api/v1/auth/login", auth.LoginHandler())
	mux.Handle("POST /api/v1/auth/logout", auth.LogoutHandler())
	mux.Handle("POST /api/v1/auth/logout-all", auth.LogoutAllHandler())
	mux.Handle("POST /api/v1/auth/password", auth.ChangePasswordHandler())
	mux.Handle("GET /api/v1/me", auth.RequireUser(http.HandlerFunc(me)))
	mux.Handle("GET /api/v1/manage", auth.RequireRole("admin")(http.HandlerFunc(manage)))
	return mux
}

func me(w http.ResponseWriter, r *http.Request) {
	token, _ := goauth.TokenFromContext(r.Context())
	fmt.Fprintf(w, "%s (%s)", token.Username, token.Role)
}

func manage(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Is Admin")
}
