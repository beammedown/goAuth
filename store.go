package goauth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Errors that stores must return (possibly wrapped) for these cases.
var (
	ErrUserNotFound  = errors.New("goauth: user not found")
	ErrUserExists    = errors.New("goauth: user already exists")
	ErrTokenNotFound = errors.New("goauth: token not found")
)

// User is an account as kept in a UserStore.
type User struct {
	Username     string
	PasswordHash string `json:"-"`
	Role         string
}

// Token is an active login. The role is the one the user had at login.
type Token struct {
	ID        string
	Username  string
	Role      string
	ExpiresAt time.Time
}

// UserStore stores accounts. Implementations must be safe for concurrent use.
type UserStore interface {
	// GetUser returns ErrUserNotFound if there is no such user.
	GetUser(ctx context.Context, username string) (User, error)
	// CreateUser returns ErrUserExists if the username is taken.
	CreateUser(ctx context.Context, user User) error
}

// TokenStore stores the active tokens; a token that isn't in it is not
// accepted. Implementations must be safe for concurrent use and may drop
// expired tokens at any time.
type TokenStore interface {
	SaveToken(ctx context.Context, token Token) error
	// GetToken returns ErrTokenNotFound if there is no such token.
	GetToken(ctx context.Context, id string) (Token, error)
	// DeleteToken returns nil if there is no such token.
	DeleteToken(ctx context.Context, id string) error
}

// MemoryUserStore is a UserStore that is lost on restart.
type MemoryUserStore struct {
	mu    sync.RWMutex
	users map[string]User
}

func NewMemoryUserStore() *MemoryUserStore {
	return &MemoryUserStore{users: make(map[string]User)}
}

func (s *MemoryUserStore) GetUser(_ context.Context, username string) (User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	user, ok := s.users[username]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

func (s *MemoryUserStore) CreateUser(_ context.Context, user User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[user.Username]; ok {
		return ErrUserExists
	}
	s.users[user.Username] = user
	return nil
}

// MemoryTokenStore is a TokenStore that is lost on restart.
type MemoryTokenStore struct {
	mu     sync.RWMutex
	tokens map[string]Token
}

func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{tokens: make(map[string]Token)}
}

// SaveToken also drops all expired tokens.
func (s *MemoryTokenStore) SaveToken(_ context.Context, token Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, t := range s.tokens {
		if !t.ExpiresAt.After(now) {
			delete(s.tokens, id)
		}
	}
	s.tokens[token.ID] = token
	return nil
}

func (s *MemoryTokenStore) GetToken(_ context.Context, id string) (Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.tokens[id]
	if !ok {
		return Token{}, ErrTokenNotFound
	}
	return token, nil
}

func (s *MemoryTokenStore) DeleteToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, id)
	return nil
}
