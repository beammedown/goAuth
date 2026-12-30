package auth

import (
	utils "beammedown/goAuth/models"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	issuer        = "caddymanager"
	tokenLifetime = time.Hour
)

// jwts holds every active token by ID. A token that is not in here is treated
// as revoked, even if its signature is valid.
var (
	jwtsMu sync.RWMutex
	jwts   = make(map[string]utils.TokenStruct)
)

func GetToken(id string) (utils.TokenStruct, error) {
	jwtsMu.RLock()
	defer jwtsMu.RUnlock()
	val, ok := jwts[id]
	if !ok {
		return utils.TokenStruct{}, errors.New("no token with this ID registered")
	}
	return val, nil
}

// SetToken registers a token and drops the ones that have expired.
func SetToken(id string, content utils.TokenStruct) {
	jwtsMu.Lock()
	defer jwtsMu.Unlock()
	now := time.Now().Unix()
	for key, token := range jwts {
		if token.Expires <= now {
			delete(jwts, key)
		}
	}
	jwts[id] = content
}

func RemoveToken(id string) {
	jwtsMu.Lock()
	defer jwtsMu.Unlock()
	delete(jwts, id)
}

func loadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return jwt.ParseRSAPrivateKeyFromPEM(keyBytes)
}

func loadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return jwt.ParseRSAPublicKeyFromPEM(keyBytes)
}

// verifyJWT checks signature and expiry and returns the token's ID.
func verifyJWT(raw string) (string, error) {
	var claims jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) {
		return loadRSAPublicKey("public.pem")
	}, jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}))
	if err != nil {
		return "", err
	}
	return claims.ID, nil
}

// CreateJWT signs a new token for the user and registers it as active.
func CreateJWT(username string, role string) (string, error) {
	key, err := loadRSAPrivateKey("private.pem")
	if err != nil {
		return "", err
	}

	id := rand.Text()
	expires := time.Now().Add(tokenLifetime).Unix()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer,
		"sub": username,
		"exp": expires,
		"jti": id,
		"rol": role,
	}).SignedString(key)
	if err != nil {
		return "", err
	}

	SetToken(id, utils.TokenStruct{
		Id:      id,
		Expires: expires,
		Issuer:  issuer,
		User:    username,
		Role:    role,
	})
	return signed, nil
}
