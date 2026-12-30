package goauth

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

type contextKey struct{}

// TokenFromContext returns the token that RequireUser or RequireRole verified
// for this request.
func TokenFromContext(ctx context.Context) (Token, bool) {
	token, ok := ctx.Value(contextKey{}).(Token)
	return token, ok
}

// RequireUser only lets requests with a valid bearer token through to next and
// answers all others with 401.
func (a *Auth) RequireUser(next http.Handler) http.Handler {
	return a.require(next, func(Token) bool { return true })
}

// RequireRole is RequireUser, but also answers with 403 unless the user has one
// of the roles.
func (a *Auth) RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return a.require(next, func(token Token) bool { return slices.Contains(roles, token.Role) })
	}
}

func (a *Auth) require(next http.Handler, allowed func(Token) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, signed, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || signed == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "Bearer token required")
			return
		}
		token, err := a.Verify(r.Context(), signed)
		if errors.Is(err, ErrInvalidToken) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "Invalid token")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !allowed(token) {
			writeError(w, http.StatusForbidden, "Forbidden")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, token)))
	})
}

// LoginHandler exchanges HTTP Basic credentials for {"token": "..."}. To accept
// credentials in another form, call LoginRequest from your own handler.
func (a *Auth) LoginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok {
			writeError(w, http.StatusUnauthorized, "Basic credentials required")
			return
		}
		signed, err := a.LoginRequest(r, username, password)
		if tooManyAttempts(w, err) {
			return
		}
		if errors.Is(err, ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "Login failed")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeToken(w, signed)
	})
}

// LogoutHandler revokes the bearer token of the request and answers with 204.
func (a *Auth) LogoutHandler() http.Handler {
	return a.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := TokenFromContext(r.Context())
		if err := a.Revoke(r.Context(), token.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// LogoutAllHandler revokes all tokens of the user who sent the request and
// answers with 204.
func (a *Auth) LogoutAllHandler() http.Handler {
	return a.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := TokenFromContext(r.Context())
		if err := a.RevokeAll(r.Context(), token.Username); err != nil {
			a.internalError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// ChangePasswordHandler changes the password of the user who sent the request.
// It expects {"old_password": "...", "new_password": "..."}, revokes all of the
// user's tokens and answers with a new one as {"token": "..."}. A wrong old
// password is answered with 403.
func (a *Auth) ChangePasswordHandler() http.Handler {
	return a.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			OldPassword string `json:"old_password"`
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}

		token, _ := TokenFromContext(r.Context())
		user, err := a.changePassword(r.Context(), a.client(r), token.Username, body.OldPassword, body.NewPassword)
		if tooManyAttempts(w, err) {
			return
		}
		if errors.Is(err, ErrInvalidPassword) {
			writeError(w, http.StatusBadRequest, "New password must have between 1 and 72 bytes")
			return
		}
		if errors.Is(err, ErrInvalidCredentials) {
			writeError(w, http.StatusForbidden, "Wrong password")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}

		signed, err := a.issue(r.Context(), user)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeToken(w, signed)
	}))
}

// tooManyAttempts answers with 429 if err is a TooManyAttemptsError.
func tooManyAttempts(w http.ResponseWriter, err error) bool {
	var limited *TooManyAttemptsError
	if !errors.As(err, &limited) {
		return false
	}
	seconds := int(math.Ceil(limited.RetryAfter.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "Too many failed attempts")
	return true
}

func (a *Auth) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.ErrorContext(r.Context(), "goauth: request failed", "path", r.URL.Path, "error", err)
	writeError(w, http.StatusInternalServerError, "Internal server error")
}

func writeToken(w http.ResponseWriter, signed string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"token": signed})
}

func writeError(w http.ResponseWriter, code int, detail string) {
	writeJSON(w, code, struct {
		Code   int    `json:"code"`
		Detail string `json:"detail"`
	}{code, detail})
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}
