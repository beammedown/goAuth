# goAuth

Username/password login, signed bearer tokens and roles for `net/http` servers.

```sh
go get github.com/beammedown/goAuth
```

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	goauth "github.com/beammedown/goAuth"
)

func main() {
	auth, err := goauth.New(goauth.Config{Users: goauth.NewMemoryUserStore()})
	if err != nil {
		log.Fatal(err)
	}
	if err := auth.Register(context.Background(), "alice", "correct horse", "admin"); err != nil {
		log.Fatal(err)
	}

	hello := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := goauth.TokenFromContext(r.Context())
		fmt.Fprintf(w, "Hello %s", token.Username)
	})

	http.Handle("POST /login", auth.LoginHandler())
	http.Handle("POST /logout", auth.LogoutHandler())
	http.Handle("GET /hello", auth.RequireUser(hello))
	http.Handle("GET /admin", auth.RequireRole("admin")(hello))
	log.Fatal(http.ListenAndServe(":8001", nil))
}
```

```sh
curl -X POST -u "alice:correct horse" localhost:8001/login   # {"token":"..."}
curl -H "Authorization: Bearer <token>" localhost:8001/hello
```

Serve this over HTTPS only: passwords and tokens are sent in headers.

## Keeping users and logins across restarts

The memory stores forget everything on restart. Use SQLite and a key file instead:

```go
db, err := sql.Open("sqlite", "file:auth.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)") // modernc.org/sqlite
store, err := sqlitestore.New(ctx, db)
key, err := goauth.LoadOrCreateKey("private.pem")
auth, err := goauth.New(goauth.Config{Users: store, Tokens: store, Key: key})
```

For another database, implement `goauth.UserStore` and `goauth.TokenStore`.

## Managing users

| Go | Effect |
| --- | --- |
| `auth.ChangePassword(ctx, user, old, new)` | Checks the old password, logs the user out everywhere |
| `auth.SetPassword(ctx, user, new)` | Same without the old password, for resets by an admin |
| `auth.SetRole(ctx, user, role)` | Applies from the user's next request on |
| `auth.RevokeAll(ctx, user)` | Logs the user out everywhere |
| `auth.DeleteUser(ctx, user)` | Deletes the user and logs them out everywhere |

Two handlers let users do this themselves:

```go
http.Handle("POST /logout-all", auth.LogoutAllHandler())
http.Handle("POST /password", auth.ChangePasswordHandler()) // {"old_password":"...","new_password":"..."}, returns a new token
```

## Rate limiting

After 20 wrong passwords from one IP address, or 100 for one username, within 15 minutes, further attempts get 429 with a `Retry-After` header. Change this with `MaxFailuresPerClient`, `MaxFailuresPerUser` and `FailureWindow` in the config.

- **Behind a reverse proxy, set `Config.ClientIP`.** Otherwise all clients share the proxy's address and lock each other out. Only read a header that your proxy overwrites, since clients can forge the others:

  ```go
  ClientIP: func(r *http.Request) string { return r.Header.Get("X-Real-IP") },
  ```
- Failures are counted in memory: a restart resets them, and several instances count separately.

## Behaviour

- Missing or invalid tokens and wrong credentials get 401, a missing role gets 403. Error bodies look like `{"code":401,"detail":"Invalid token"}`.
- Tokens expire after one hour by default. Role changes apply to existing tokens immediately, and tokens of deleted users stop working.
- `LoginHandler` reads HTTP Basic credentials. For a JSON or form login, call `auth.LoginRequest` in your own handler.

[`examples/server`](examples/server) is a complete server. Run it with `go run ./examples/server`.
