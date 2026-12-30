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

## Behaviour

- Missing or invalid tokens and wrong credentials get 401, a missing role gets 403. Error bodies look like `{"code":401,"detail":"Invalid token"}`.
- A token keeps the role the user had at login until it expires (after one hour by default) or is revoked.
- `LoginHandler` reads HTTP Basic credentials. For a JSON or form login, call `auth.Login` in your own handler.
- There is no rate limiting; put it in front of the login route.

[`examples/server`](examples/server) is a complete server. Run it with `go run ./examples/server`.
