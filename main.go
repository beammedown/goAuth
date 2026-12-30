package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"

	"beammedown/goAuth/auth"
	"beammedown/goAuth/logic"
	"beammedown/goAuth/models"

	"github.com/gorilla/mux"
)

func postbody(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Postit")
}

func adminCheck(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Is Admin")
}

func fooHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Homepage Endpoint")
}

func blacklistToken(w http.ResponseWriter, r *http.Request) {
	token, ok := auth.TokenFromContext(r.Context())
	if !ok {
		utils.SendError(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	auth.RemoveToken(token.Id)
	w.WriteHeader(http.StatusOK)
}

func funnyfoo(w http.ResponseWriter, r *http.Request) {
	var revproxy utils.NewReverseProxy
	utils.Logger.Info().Msg("In Funny Foo")
	err := json.NewDecoder(r.Body).Decode(&revproxy)
	if err != nil {
		utils.SendError(w, "Internal Server Error", http.StatusInternalServerError)
		utils.Logger.Error().Err(err).Msg("")
		return
	}
	utils.Logger.Info().Msg("Decoded")
	err = needsReverseProxy(revproxy)
	if err != nil {
		utils.SendError(w, "Bad Request", http.StatusBadRequest)
		utils.Logger.Error().Err(err).Msg("")
		return
	}
	err = json.NewEncoder(w).Encode(revproxy)
	if err != nil {
		utils.SendError(w, "Internal Server Error", http.StatusInternalServerError)
		utils.Logger.Error().Err(err).Msg("")
		return
	}

	utils.Logger.Info().Msg("Encoded to send")
}

func needsReverseProxy(reverseproxy utils.NewReverseProxy) error {
	if reverseproxy.Route == "" {
		return errors.New("No Route given")
	}
	if reverseproxy.Redirect == "" {
		return errors.New("No Redirect given")
	}
	if reverseproxy.LocalPort == 0 {
		return errors.New("No LocalPort given")
	}
	return nil
}

func logthis(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		infostring := fmt.Sprintf("Getting %s Request on %s", r.Method, r.URL)
		utils.Logger.Info().Msg(infostring)
		next.ServeHTTP(w, r)
	})
}

func CustomNotFoundHandler(w http.ResponseWriter, r *http.Request) {
	utils.Logger.Error().Msg("Route not Found, responding with 404")
	utils.SendError(w, "Not Found", http.StatusNotFound)
}

func newRouter(app *logic.App) http.Handler {
	router := mux.NewRouter()
	router.Use(logthis)

	authRouter := mux.NewRouter().PathPrefix("/api/v1/auth").Subrouter()

	elevatedRouter := mux.NewRouter().PathPrefix("/api/v1").Subrouter()
	elevatedRouter.Use(auth.IsAuthorized)

	adminRouter := mux.NewRouter().PathPrefix("/api/v1/manage").Subrouter()
	adminRouter.Use(auth.IsAdmin)

	// Order matters: /api/v1 also matches the two more specific prefixes.
	router.PathPrefix("/api/v1/auth").Handler(authRouter)
	router.PathPrefix("/api/v1/manage").Handler(adminRouter)
	router.PathPrefix("/api/v1").Handler(elevatedRouter)

	router.HandleFunc("/foo", fooHandler).Methods("GET")
	router.HandleFunc("/rproxy", funnyfoo)
	authRouter.HandleFunc("/login", auth.Login(app)).Methods("POST")
	elevatedRouter.HandleFunc("/poster", postbody).Methods("POST")
	elevatedRouter.HandleFunc("/blacklist", blacklistToken).Methods("POST")
	adminRouter.HandleFunc("/is", adminCheck).Methods("POST")

	for _, r := range []*mux.Router{router, authRouter, elevatedRouter, adminRouter} {
		r.NotFoundHandler = http.HandlerFunc(CustomNotFoundHandler)
	}
	return router
}

func main() {
	utils.SetupLogger()
	app := logic.App{}
	err := app.InitDB()
	if err != nil {
		utils.Logger.Err(err).Msg("")
		os.Exit(1)
	}
	err = app.AddUser("someone", "passing", "user")
	if err != nil {
		utils.Logger.Err(err).Msg("")
		os.Exit(1)
	}

	utils.Logger.Info().Msg("Running on Port 8001")
	utils.Logger.Fatal().Err(http.ListenAndServe(":8001", newRouter(&app))).Msg("Server stopped")
}
