package auth

import (
	"beammedown/goAuth/logic"
	utils "beammedown/goAuth/models"
	"context"
	"errors"
	"net/http"
	"strings"
)

type LoginResponse struct {
	Token string `json:"token"`
}

type contextKey struct{}

// TokenFromContext returns the token that IsAuthorized or IsAdmin verified for
// this request.
func TokenFromContext(ctx context.Context) (utils.TokenStruct, bool) {
	token, ok := ctx.Value(contextKey{}).(utils.TokenStruct)
	return token, ok
}

// IsAuthorized only lets requests through that carry a valid, non-revoked
// bearer token.
func IsAuthorized(next http.Handler) http.Handler {
	return requireToken(next, func(utils.TokenStruct) bool { return true })
}

// IsAdmin is IsAuthorized, but additionally requires the "admin" role.
func IsAdmin(next http.Handler) http.Handler {
	return requireToken(next, func(token utils.TokenStruct) bool { return token.Role == "admin" })
}

func requireToken(next http.Handler, allowed func(utils.TokenStruct) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header == "" {
			utils.Logger.Info().Msg("No Auth Header")
			utils.SendError(w, "No Auth Provided", http.StatusBadRequest)
			return
		}
		scheme, raw, ok := strings.Cut(header, " ")
		if !ok || scheme != "Bearer" || raw == "" || strings.Contains(raw, " ") {
			utils.Logger.Info().Msg("Badly formatted Auth Header")
			utils.SendError(w, "Bad Auth Header", http.StatusBadRequest)
			return
		}

		id, err := verifyJWT(raw)
		if err != nil {
			utils.Logger.Info().Err(err).Msg("Error while checking Token")
			utils.SendError(w, "Bad Token", http.StatusBadRequest)
			return
		}
		token, err := GetToken(id)
		if err != nil {
			utils.Logger.Info().Msg("Token is revoked or unknown")
			utils.SendError(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if !allowed(token) {
			utils.Logger.Info().Str("user", token.User).Msg("Token lacks the required role")
			utils.SendError(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, token)))
	})
}

// Login exchanges HTTP Basic credentials for a signed token.
func Login(app *logic.App) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			utils.SendError(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") == "" {
			utils.SendError(w, "No Auth Provided", http.StatusBadRequest)
			return
		}
		username, password, ok := r.BasicAuth()
		if !ok {
			utils.SendError(w, "Bad Auth Header", http.StatusBadRequest)
			return
		}

		user, err := app.Authenticate(username, password)
		if errors.Is(err, logic.ErrInvalidCredentials) {
			utils.SendError(w, "Login Failed", http.StatusBadRequest)
			return
		}
		if err != nil {
			utils.Logger.Err(err).Msg("Error while authenticating")
			utils.SendError(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		token, err := CreateJWT(user.Username, user.Role)
		if err != nil {
			utils.Logger.Err(err).Msg("Error creating JWT")
			utils.SendError(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		utils.RespondwithJson(w, LoginResponse{Token: token})
	}
}
