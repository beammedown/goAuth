package logic

import (
	utils "beammedown/goAuth/models"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// ErrInvalidCredentials is returned by Authenticate for an unknown user as well
// as for a wrong password, so callers can't leak which one it was.
var ErrInvalidCredentials = errors.New("invalid credentials")

// dummyHash is compared against when the user doesn't exist, so that response
// times don't reveal which usernames are taken.
var dummyHash = sync.OnceValues(func() ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte("dummy"), bcrypt.DefaultCost)
})

type App struct {
	DB *sql.DB
}

// InitDB opens db.sqlite3, recreates the Users table (dropping all existing
// users) and adds the two default users from the environment.
func (a *App) InitDB() error {
	var err error
	a.DB, err = sql.Open("sqlite", "db.sqlite3")
	if err != nil {
		return err
	}

	if _, err = a.DB.Exec(`
		DROP TABLE IF EXISTS Users;
		CREATE TABLE Users(
		id INTEGER PRIMARY KEY NOT NULL,
		username TEXT NOT NULL UNIQUE,
		password TEXT NOT NULL,
		role TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);
		`); err != nil {
		return err
	}

	for _, prefix := range []string{"DEFAULT", "DEFAULT_ADMIN"} {
		err := a.AddUser(os.Getenv(prefix+"_USER"), os.Getenv(prefix+"_PASSWORD"), os.Getenv(prefix+"_ROLE"))
		if err != nil {
			return fmt.Errorf("adding user from %s_USER/%s_PASSWORD: %w", prefix, prefix, err)
		}
	}
	return nil
}

// Authenticate returns the user if the password matches, and
// ErrInvalidCredentials if it doesn't or if there is no such user.
func (a *App) Authenticate(username string, password string) (utils.DbSchema, error) {
	var user utils.DbSchema
	err := a.DB.QueryRow(
		"SELECT id, username, password, role, created_at FROM Users WHERE username = ?", username,
	).Scan(&user.Id, &user.Username, &user.Password, &user.Role, &user.Created_at)
	if errors.Is(err, sql.ErrNoRows) {
		hash, err := dummyHash()
		if err != nil {
			return utils.DbSchema{}, err
		}
		_ = bcrypt.CompareHashAndPassword(hash, []byte(password))
		return utils.DbSchema{}, ErrInvalidCredentials
	}
	if err != nil {
		return utils.DbSchema{}, err
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return utils.DbSchema{}, ErrInvalidCredentials
	}
	if err != nil {
		return utils.DbSchema{}, err
	}
	return user, nil
}

// AddUser stores a new user with a hashed password. The role defaults to "user".
func (a *App) AddUser(username string, password string, role string) error {
	if username == "" {
		return errors.New("no username provided")
	}
	if password == "" {
		return errors.New("no password provided")
	}
	if role == "" {
		role = "user"
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = a.DB.Exec("INSERT INTO Users (username, password, role) VALUES (?, ?, ?)", username, string(hash), role)
	return err
}
