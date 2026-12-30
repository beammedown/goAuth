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
	"net/http"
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

	defaultMaxFailuresPerClient = 20
	defaultMaxFailuresPerUser   = 100
	defaultFailureWindow        = 15 * time.Minute

	maxPasswordBytes = 72 // bcrypt ignores or rejects everything beyond
)

var (
	// ErrInvalidCredentials is returned for an unknown user as well as for a
	// wrong password, so that callers can't leak which one it was.
	ErrInvalidCredentials = errors.New("goauth: invalid credentials")
	// ErrInvalidToken is returned for tokens that are malformed, expired,
	// revoked or not signed by this Auth's key.
	ErrInvalidToken = errors.New("goauth: invalid token")
	// ErrInvalidPassword is returned when setting an unusable password.
	ErrInvalidPassword = errors.New("goauth: password must have between 1 and 72 bytes")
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

	// MaxFailuresPerClient and MaxFailuresPerUser limit how many wrong passwords
	// a client IP may send, and how many may be sent for a username by all
	// clients together, within FailureWindow. They default to 20 and 100 per 15
	// minutes; negative means unlimited. The user limit is higher because anyone
	// can use it to lock a user out. Failures are counted in memory, separately
	// for each Auth.
	MaxFailuresPerClient int
	MaxFailuresPerUser   int
	FailureWindow        time.Duration

	// ClientIP returns the client's IP address for MaxFailuresPerClient. It
	// defaults to the one in Request.RemoteAddr. Set it behind a reverse proxy,
	// where all clients would share the proxy's address otherwise, and only use
	// headers there that the proxy overwrites.
	ClientIP func(*http.Request) string

	// Logger receives internal errors that the HTTP handlers hide from
	// clients. Defaults to slog.Default().
	Logger *slog.Logger
}

// Auth authenticates users and issues and verifies their tokens. Create it with
// New. It is safe for concurrent use.
type Auth struct {
	users       UserStore
	tokens      TokenStore
	key         *rsa.PrivateKey
	issuer      string
	lifetime    time.Duration
	cost        int
	clientLimit *limiter
	userLimit   *limiter
	clientIP    func(*http.Request) string
	logger      *slog.Logger
	dummyHash   []byte
}

// New validates the config and fills in its defaults.
func New(cfg Config) (*Auth, error) {
	if cfg.Users == nil {
		return nil, errors.New("goauth: Config.Users is required")
	}
	if cfg.TokenLifetime < 0 {
		return nil, errors.New("goauth: Config.TokenLifetime must not be negative")
	}
	if cfg.FailureWindow < 0 {
		return nil, errors.New("goauth: Config.FailureWindow must not be negative")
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
	if cfg.MaxFailuresPerClient == 0 {
		cfg.MaxFailuresPerClient = defaultMaxFailuresPerClient
	}
	if cfg.MaxFailuresPerUser == 0 {
		cfg.MaxFailuresPerUser = defaultMaxFailuresPerUser
	}
	if cfg.FailureWindow == 0 {
		cfg.FailureWindow = defaultFailureWindow
	}
	if cfg.ClientIP == nil {
		cfg.ClientIP = remoteIP
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	dummyHash, err := bcrypt.GenerateFromPassword([]byte("dummy"), cfg.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("goauth: Config.BcryptCost: %w", err)
	}
	return &Auth{
		users:       cfg.Users,
		tokens:      cfg.Tokens,
		key:         cfg.Key,
		issuer:      cfg.Issuer,
		lifetime:    cfg.TokenLifetime,
		cost:        cfg.BcryptCost,
		clientLimit: newLimiter(cfg.MaxFailuresPerClient, cfg.FailureWindow),
		userLimit:   newLimiter(cfg.MaxFailuresPerUser, cfg.FailureWindow),
		clientIP:    cfg.ClientIP,
		logger:      cfg.Logger,
		dummyHash:   dummyHash,
	}, nil
}

// Register creates a user. An empty role means DefaultRole. It returns
// ErrUserExists if the username is taken and ErrInvalidPassword if the password
// can't be used.
func (a *Auth) Register(ctx context.Context, username, password, role string) error {
	if username == "" {
		return errors.New("goauth: username is empty")
	}
	if strings.Contains(username, ":") {
		return errors.New("goauth: username must not contain a colon") // Basic auth can't transmit it
	}
	if role == "" {
		role = DefaultRole
	}
	hash, err := a.hash(password)
	if err != nil {
		return err
	}
	return a.users.CreateUser(ctx, User{
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		Generation:   rand.Text(),
	})
}

// ChangePassword sets a new password if the old one is correct, and returns
// ErrInvalidCredentials otherwise. All tokens of the user become invalid.
func (a *Auth) ChangePassword(ctx context.Context, username, oldPassword, newPassword string) error {
	_, err := a.changePassword(ctx, "", username, oldPassword, newPassword)
	return err
}

func (a *Auth) changePassword(ctx context.Context, client, username, oldPassword, newPassword string) (User, error) {
	if err := validatePassword(newPassword); err != nil {
		return User{}, err
	}
	user, err := a.checkPassword(ctx, client, username, oldPassword)
	if err != nil {
		return User{}, err
	}
	user.PasswordHash, err = a.hash(newPassword)
	if err != nil {
		return User{}, err
	}
	user.Generation = rand.Text()
	return user, a.users.UpdateUser(ctx, username, UserUpdate{
		PasswordHash: user.PasswordHash,
		Generation:   user.Generation,
	})
}

// SetPassword sets a new password without asking for the old one, e.g. for a
// reset by an admin. All tokens of the user become invalid.
func (a *Auth) SetPassword(ctx context.Context, username, password string) error {
	hash, err := a.hash(password)
	if err != nil {
		return err
	}
	return a.users.UpdateUser(ctx, username, UserUpdate{PasswordHash: hash, Generation: rand.Text()})
}

// SetRole changes the user's role. It applies to the user's existing tokens
// from their next request on.
func (a *Auth) SetRole(ctx context.Context, username, role string) error {
	if role == "" {
		return errors.New("goauth: role is empty")
	}
	return a.users.UpdateUser(ctx, username, UserUpdate{Role: role})
}

// DeleteUser deletes the user. All tokens of the user become invalid, and stay
// so if the username is registered again.
func (a *Auth) DeleteUser(ctx context.Context, username string) error {
	return a.users.DeleteUser(ctx, username)
}

// Login checks the credentials and returns a new signed token. It returns
// ErrInvalidCredentials if they are wrong and a *TooManyAttemptsError if the
// user is rate limited. In an HTTP handler use LoginRequest instead, which also
// limits the client.
func (a *Auth) Login(ctx context.Context, username, password string) (string, error) {
	return a.login(ctx, "", username, password)
}

// LoginRequest is Login, but also rate limits the client that sent the request.
func (a *Auth) LoginRequest(r *http.Request, username, password string) (string, error) {
	return a.login(r.Context(), a.client(r), username, password)
}

func (a *Auth) client(r *http.Request) string {
	return clientKey(a.clientIP(r))
}

func (a *Auth) login(ctx context.Context, client, username, password string) (string, error) {
	user, err := a.checkPassword(ctx, client, username, password)
	if err != nil {
		return "", err
	}
	return a.issue(ctx, user)
}

// checkPassword is the only place that compares passwords, so that every way to
// guess one is rate limited. An empty client is not limited.
func (a *Auth) checkPassword(ctx context.Context, client, username, password string) (User, error) {
	now := time.Now()
	refundClient := func() {}
	if client != "" {
		var err error
		if refundClient, err = a.clientLimit.take(client, now); err != nil {
			return User{}, err
		}
	}
	refundUser, err := a.userLimit.take(username, now)
	if err != nil {
		refundClient()
		return User{}, err
	}

	user, err := a.comparePassword(ctx, username, password)
	if !errors.Is(err, ErrInvalidCredentials) {
		refundClient()
		refundUser()
	}
	return user, err
}

func (a *Auth) comparePassword(ctx context.Context, username, password string) (User, error) {
	user, err := a.users.GetUser(ctx, username)
	if errors.Is(err, ErrUserNotFound) {
		// Spend the same time as for an existing user, so that response times
		// don't reveal which usernames are taken.
		_ = bcrypt.CompareHashAndPassword(a.dummyHash, []byte(password))
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, fmt.Errorf("goauth: getting user: %w", err)
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, fmt.Errorf("goauth: comparing password: %w", err)
	}
	return user, nil
}

func validatePassword(password string) error {
	if password == "" || len(password) > maxPasswordBytes {
		return ErrInvalidPassword
	}
	return nil
}

func (a *Auth) hash(password string) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), a.cost)
	if err != nil {
		return "", fmt.Errorf("goauth: hashing password: %w", err)
	}
	return string(hash), nil
}

func (a *Auth) issue(ctx context.Context, user User) (string, error) {
	now := time.Now()
	token := Token{
		ID:         rand.Text(),
		Username:   user.Username,
		Role:       user.Role,
		Generation: user.Generation,
		ExpiresAt:  now.Add(a.lifetime).Truncate(time.Second),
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

// Verify checks a signed token and returns the Token it belongs to, with
// the current role of the user. It returns ErrInvalidToken if the token must not
// be accepted.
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

	user, err := a.users.GetUser(ctx, token.Username)
	if errors.Is(err, ErrUserNotFound) {
		return Token{}, fmt.Errorf("%w: user was deleted", ErrInvalidToken)
	}
	if err != nil {
		return Token{}, fmt.Errorf("goauth: getting user: %w", err)
	}
	if token.Generation != user.Generation {
		return Token{}, fmt.Errorf("%w: revoked", ErrInvalidToken)
	}
	token.Role = user.Role
	return token, nil
}

// Revoke makes the token with this ID invalid. Revoking an unknown token is not
// an error.
func (a *Auth) Revoke(ctx context.Context, id string) error {
	return a.tokens.DeleteToken(ctx, id)
}

// RevokeAll makes all current tokens of the user invalid.
func (a *Auth) RevokeAll(ctx context.Context, username string) error {
	return a.users.UpdateUser(ctx, username, UserUpdate{Generation: rand.Text()})
}
