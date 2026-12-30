// Package goauth adds username/password login, signed bearer tokens and
// role-based access control to net/http servers.
//
//	auth, err := goauth.New(goauth.Config{Users: goauth.NewMemoryUserStore()})
//	...
//	mux.Handle("POST /login", auth.LoginHandler())
//	mux.Handle("GET /profile", auth.RequireUser(profile))
//	mux.Handle("GET /admin", auth.RequireRole("admin")(admin))
package goauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	// DefaultRole is given to users registered without a role.
	DefaultRole = "user"

	defaultIssuer        = "goauth"
	defaultTokenLifetime = time.Hour
)

var (
	// ErrInvalidCredentials is returned for an unknown user as well as for a
	// wrong password, so that callers can't leak which one it was.
	ErrInvalidCredentials = errors.New("goauth: invalid credentials")
	// ErrInvalidToken is returned for tokens that are malformed, expired,
	// revoked or not signed by this Auth's key.
	ErrInvalidToken = errors.New("goauth: invalid token")
)

// Config configures an Auth. Only Users is required.
type Config struct {
	// Users stores the accounts.
	Users UserStore

	// Tokens stores the active tokens. Defaults to a MemoryTokenStore, which
	// logs everyone out on restart.
	Tokens TokenStore

	// Key signs the tokens, see LoadOrCreateKey. It may only be left out
	// together with Tokens; a temporary key is generated then.
	Key *rsa.PrivateKey

	// Issuer is the "iss" claim of issued tokens and is required to match on
	// verification. Defaults to "goauth".
	Issuer string

	// TokenLifetime defaults to one hour.
	TokenLifetime time.Duration

	// BcryptCost defaults to bcrypt.DefaultCost.
	BcryptCost int

	// Logger receives internal errors that the HTTP handlers hide from
	// clients. Defaults to slog.Default().
	Logger *slog.Logger
}

// Auth authenticates users and issues and verifies their tokens. Create it with
// New. It is safe for concurrent use.
type Auth struct {
	users     UserStore
	tokens    TokenStore
	key       *rsa.PrivateKey
	issuer    string
	lifetime  time.Duration
	cost      int
	logger    *slog.Logger
	dummyHash []byte
}

// New validates the config and fills in its defaults.
func New(cfg Config) (*Auth, error) {
	if cfg.Users == nil {
		return nil, errors.New("goauth: Config.Users is required")
	}
	if cfg.TokenLifetime < 0 {
		return nil, errors.New("goauth: Config.TokenLifetime must not be negative")
	}
	if cfg.Key == nil {
		if cfg.Tokens != nil {
			return nil, errors.New("goauth: Config.Key is required when Config.Tokens is set")
		}
		key, err := rsa.GenerateKey(rand.Reader, keyBits)
		if err != nil {
			return nil, fmt.Errorf("goauth: generating key: %w", err)
		}
		cfg.Key = key
	}
	if cfg.Tokens == nil {
		cfg.Tokens = NewMemoryTokenStore()
	}
	if cfg.Issuer == "" {
		cfg.Issuer = defaultIssuer
	}
	if cfg.TokenLifetime == 0 {
		cfg.TokenLifetime = defaultTokenLifetime
	}
	if cfg.BcryptCost == 0 {
		cfg.BcryptCost = bcrypt.DefaultCost
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	dummyHash, err := bcrypt.GenerateFromPassword([]byte("dummy"), cfg.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("goauth: Config.BcryptCost: %w", err)
	}
	return &Auth{
		users:     cfg.Users,
		tokens:    cfg.Tokens,
		key:       cfg.Key,
		issuer:    cfg.Issuer,
		lifetime:  cfg.TokenLifetime,
		cost:      cfg.BcryptCost,
		logger:    cfg.Logger,
		dummyHash: dummyHash,
	}, nil
}

// Register creates a user. An empty role means DefaultRole. It returns
// ErrUserExists if the username is taken. Passwords are limited to 72 bytes by
// bcrypt.
func (a *Auth) Register(ctx context.Context, username, password, role string) error {
	if username == "" {
		return errors.New("goauth: username is empty")
	}
	if strings.Contains(username, ":") {
		return errors.New("goauth: username must not contain a colon") // Basic auth can't transmit it
	}
	if password == "" {
		return errors.New("goauth: password is empty")
	}
	if role == "" {
		role = DefaultRole
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), a.cost)
	if err != nil {
		return fmt.Errorf("goauth: hashing password: %w", err)
	}
	return a.users.CreateUser(ctx, User{Username: username, PasswordHash: string(hash), Role: role})
}

// Login checks the credentials and returns a new signed token. It returns
// ErrInvalidCredentials if they are wrong.
func (a *Auth) Login(ctx context.Context, username, password string) (string, error) {
	user, err := a.users.GetUser(ctx, username)
	if errors.Is(err, ErrUserNotFound) {
		// Spend the same time as for an existing user, so that response times
		// don't reveal which usernames are taken.
		_ = bcrypt.CompareHashAndPassword(a.dummyHash, []byte(password))
		return "", ErrInvalidCredentials
	}
	if err != nil {
		return "", fmt.Errorf("goauth: getting user: %w", err)
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return "", ErrInvalidCredentials
	}
	if err != nil {
		return "", fmt.Errorf("goauth: comparing password: %w", err)
	}
	return a.issue(ctx, user)
}

func (a *Auth) issue(ctx context.Context, user User) (string, error) {
	now := time.Now()
	token := Token{
		ID:        rand.Text(),
		Username:  user.Username,
		Role:      user.Role,
		ExpiresAt: now.Add(a.lifetime).Truncate(time.Second),
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": a.issuer,
		"sub": token.Username,
		"iat": now.Unix(),
		"exp": token.ExpiresAt.Unix(),
		"jti": token.ID,
		"rol": token.Role,
	}).SignedString(a.key)
	if err != nil {
		return "", fmt.Errorf("goauth: signing token: %w", err)
	}
	if err := a.tokens.SaveToken(ctx, token); err != nil {
		return "", fmt.Errorf("goauth: saving token: %w", err)
	}
	return signed, nil
}

// Verify checks a signed token and returns the stored Token it belongs to. It
// returns ErrInvalidToken if the token must not be accepted.
func (a *Auth) Verify(ctx context.Context, signed string) (Token, error) {
	var claims jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(signed, &claims,
		func(*jwt.Token) (any, error) { return &a.key.PublicKey, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(a.issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return Token{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	token, err := a.tokens.GetToken(ctx, claims.ID)
	if errors.Is(err, ErrTokenNotFound) {
		return Token{}, fmt.Errorf("%w: revoked or unknown", ErrInvalidToken)
	}
	if err != nil {
		return Token{}, fmt.Errorf("goauth: getting token: %w", err)
	}
	return token, nil
}

// Revoke makes the token with this ID invalid. Revoking an unknown token is not
// an error.
func (a *Auth) Revoke(ctx context.Context, id string) error {
	return a.tokens.DeleteToken(ctx, id)
}
