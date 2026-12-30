package goauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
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
// credentials in another form, call Login from your own handler.
func (a *Auth) LoginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok {
			writeError(w, http.StatusUnauthorized, "Basic credentials required")
			return
		}
		signed, err := a.Login(r.Context(), username, password)
		if errors.Is(err, ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "Login failed")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"token": signed})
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

func (a *Auth) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.ErrorContext(r.Context(), "goauth: request failed", "path", r.URL.Path, "error", err)
	writeError(w, http.StatusInternalServerError, "Internal server error")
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
