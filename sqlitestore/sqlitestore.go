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
			role TEXT NOT NULL,
			generation TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS goauth_tokens (
			id TEXT PRIMARY KEY NOT NULL,
			username TEXT NOT NULL,
			role TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			generation TEXT NOT NULL DEFAULT ''
		)`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return nil, fmt.Errorf("sqlitestore: creating tables: %w", err)
		}
	}
	for _, table := range []string{"goauth_users", "goauth_tokens"} {
		if err := addGeneration(ctx, db, table); err != nil {
			return nil, fmt.Errorf("sqlitestore: updating table %s: %w", table, err)
		}
	}
	return &Store{db: db}, nil
}

// addGeneration upgrades tables created before the generation column existed.
func addGeneration(ctx context.Context, db *sql.DB, table string) error {
	var exists bool
	err := db.QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name = 'generation')", table,
	).Scan(&exists)
	if err != nil || exists {
		return err
	}
	_, err = db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN generation TEXT NOT NULL DEFAULT ''")
	return err
}

func (s *Store) GetUser(ctx context.Context, username string) (goauth.User, error) {
	var user goauth.User
	err := s.db.QueryRowContext(ctx,
		"SELECT username, password_hash, role, generation FROM goauth_users WHERE username = ?", username,
	).Scan(&user.Username, &user.PasswordHash, &user.Role, &user.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.User{}, goauth.ErrUserNotFound
	}
	return user, err
}

func (s *Store) CreateUser(ctx context.Context, user goauth.User) error {
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO goauth_users (username, password_hash, role, generation) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
		user.Username, user.PasswordHash, user.Role, user.Generation)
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

func (s *Store) UpdateUser(ctx context.Context, username string, update goauth.UserUpdate) error {
	return s.execUser(ctx, `UPDATE goauth_users SET
		password_hash = COALESCE(NULLIF(?, ''), password_hash),
		role = COALESCE(NULLIF(?, ''), role),
		generation = COALESCE(NULLIF(?, ''), generation)
		WHERE username = ?`,
		update.PasswordHash, update.Role, update.Generation, username)
}

func (s *Store) DeleteUser(ctx context.Context, username string) error {
	return s.execUser(ctx, "DELETE FROM goauth_users WHERE username = ?", username)
}

// execUser returns goauth.ErrUserNotFound if the statement affects no row.
func (s *Store) execUser(ctx context.Context, statement string, args ...any) error {
	res, err := s.db.ExecContext(ctx, statement, args...)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return goauth.ErrUserNotFound
	}
	return nil
}

// SaveToken also drops all expired tokens.
func (s *Store) SaveToken(ctx context.Context, token goauth.Token) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM goauth_tokens WHERE expires_at <= ?", time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO goauth_tokens (id, username, role, expires_at, generation) VALUES (?, ?, ?, ?, ?)",
		token.ID, token.Username, token.Role, token.ExpiresAt.Unix(), token.Generation)
	return err
}

func (s *Store) GetToken(ctx context.Context, id string) (goauth.Token, error) {
	var token goauth.Token
	var expires int64
	err := s.db.QueryRowContext(ctx,
		"SELECT id, username, role, expires_at, generation FROM goauth_tokens WHERE id = ?", id,
	).Scan(&token.ID, &token.Username, &token.Role, &expires, &token.Generation)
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
