// Package sqlitestore keeps goauth users and tokens in a SQLite database. It
// works with any SQLite driver; import one yourself, e.g. modernc.org/sqlite.
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	goauth "github.com/beammedown/goAuth"
)

// Store is both a goauth.UserStore and a goauth.TokenStore.
type Store struct {
	db *sql.DB
}

var (
	_ goauth.UserStore  = (*Store)(nil)
	_ goauth.TokenStore = (*Store)(nil)
)

// New creates the tables goauth_users and goauth_tokens if they don't exist.
// The caller stays responsible for closing db.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS goauth_users (
			username TEXT PRIMARY KEY NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS goauth_tokens (
			id TEXT PRIMARY KEY NOT NULL,
			username TEXT NOT NULL,
			role TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return nil, fmt.Errorf("sqlitestore: creating tables: %w", err)
		}
	}
	return &Store{db: db}, nil
}

func (s *Store) GetUser(ctx context.Context, username string) (goauth.User, error) {
	var user goauth.User
	err := s.db.QueryRowContext(ctx,
		"SELECT username, password_hash, role FROM goauth_users WHERE username = ?", username,
	).Scan(&user.Username, &user.PasswordHash, &user.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.User{}, goauth.ErrUserNotFound
	}
	return user, err
}

func (s *Store) CreateUser(ctx context.Context, user goauth.User) error {
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO goauth_users (username, password_hash, role) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
		user.Username, user.PasswordHash, user.Role)
	if err != nil {
		return err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return goauth.ErrUserExists
	}
	return nil
}

// SaveToken also drops all expired tokens.
func (s *Store) SaveToken(ctx context.Context, token goauth.Token) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM goauth_tokens WHERE expires_at <= ?", time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO goauth_tokens (id, username, role, expires_at) VALUES (?, ?, ?, ?)",
		token.ID, token.Username, token.Role, token.ExpiresAt.Unix())
	return err
}

func (s *Store) GetToken(ctx context.Context, id string) (goauth.Token, error) {
	var token goauth.Token
	var expires int64
	err := s.db.QueryRowContext(ctx,
		"SELECT id, username, role, expires_at FROM goauth_tokens WHERE id = ?", id,
	).Scan(&token.ID, &token.Username, &token.Role, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.Token{}, goauth.ErrTokenNotFound
	}
	token.ExpiresAt = time.Unix(expires, 0)
	return token, err
}

func (s *Store) DeleteToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM goauth_tokens WHERE id = ?", id)
	return err
}
