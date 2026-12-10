// Command example signs a user in with AnvilID using the authorization code flow with
// PKCE (S256), github.com/coreos/go-oidc/v3 and golang.org/x/oauth2.
//
// Configuration comes from the environment:
//
//	ANVILID_ISSUER         issuer URL, exactly as AnvilID advertises it (e.g. http://localhost:8080)
//	ANVILID_CLIENT_ID      client id (example-go in the shared seed)
//	ANVILID_CLIENT_SECRET  client secret
//	APP_ADDR               listen address (default localhost:8082)
//	APP_URL                public base URL of this app (default http://localhost:8082)
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	stateCookie    = "example_state"
	nonceCookie    = "example_nonce"
	verifierCookie = "example_verifier"
	sessionCookie  = "example_session"
)

type session struct {
	Email   string
	Subject string
	IDToken string
}

type app struct {
	conf     oauth2.Config
	verifier *oidc.IDTokenVerifier
	provider *oidc.Provider
	baseURL  string

	mu       sync.Mutex
	sessions map[string]session
}

func main() {
	issuer := mustEnv("ANVILID_ISSUER")
	clientID := mustEnv("ANVILID_CLIENT_ID")
	clientSecret := mustEnv("ANVILID_CLIENT_SECRET")
	addr := envOr("APP_ADDR", "localhost:8082")
	baseURL := strings.TrimSuffix(envOr("APP_URL", "http://localhost:8082"), "/")

	// Discovery: fetches {issuer}/.well-known/openid-configuration and checks that the
	// advertised issuer equals ANVILID_ISSUER exactly.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		log.Fatalf("discovery for %s failed: %v", issuer, err)
	}

	a := &app{
		conf: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  baseURL + "/callback",
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
		provider: provider,
		baseURL:  baseURL,
		sessions: map[string]session{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})

	log.Printf("listening on %s (issuer %s, client %s)", baseURL, issuer, clientID)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>AnvilID Go example</title></head>
<body>
<h1>AnvilID Go example</h1>
{{if .}}
<p>Signed in as <strong>{{.Email}}</strong> (subject {{.Subject}}).</p>
<form method="post" action="/logout"><button type="submit">Sign out</button></form>
{{else}}
<p>You are not signed in.</p>
<p><a href="/login">Sign in with AnvilID</a></p>
{{end}}
</body>
</html>
`))

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	var s *session
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		if v, ok := a.sessions[c.Value]; ok {
			s = &v
		}
		a.mu.Unlock()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, s); err != nil {
		log.Printf("render: %v", err)
	}
}

// login starts the authorization code flow. state, nonce and the PKCE verifier are kept in
// short-lived HttpOnly cookies and checked in callback.
func (a *app) login(w http.ResponseWriter, r *http.Request) {
	state, err := randomString()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomString()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()

	a.setTempCookie(w, stateCookie, state)
	a.setTempCookie(w, nonceCookie, nonce)
	a.setTempCookie(w, verifierCookie, verifier)

	authURL := a.conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		http.Error(w, "authorization failed: "+e, http.StatusBadRequest)
		return
	}
	state, err := r.Cookie(stateCookie)
	if err != nil || state.Value == "" || q.Get("state") != state.Value {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	verifier, err := r.Cookie(verifierCookie)
	if err != nil || verifier.Value == "" {
		http.Error(w, "missing PKCE verifier", http.StatusBadRequest)
		return
	}
	nonce, err := r.Cookie(nonceCookie)
	if err != nil || nonce.Value == "" {
		http.Error(w, "missing nonce", http.StatusBadRequest)
		return
	}
	for _, name := range []string{stateCookie, nonceCookie, verifierCookie} {
		a.clearCookie(w, name)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := a.conf.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier.Value))
	if err != nil {
		log.Printf("token exchange: %v", err)
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		http.Error(w, "no id_token in token response", http.StatusBadGateway)
		return
	}
	idToken, err := a.verifier.Verify(ctx, rawID)
	if err != nil {
		log.Printf("id token verification: %v", err)
		http.Error(w, "invalid id_token", http.StatusBadRequest)
		return
	}
	if idToken.Nonce != nonce.Value {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "unreadable claims", http.StatusBadRequest)
		return
	}
	email := claims.Email
	if email == "" {
		// The ID token may omit email; fall back to the UserInfo endpoint.
		info, err := a.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			log.Printf("userinfo: %v", err)
		} else {
			email = info.Email
		}
	}

	id, err := randomString()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.mu.Lock()
	a.sessions[id] = session{Email: email, Subject: idToken.Subject, IDToken: rawID}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: a.secure(),
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

// logout drops the local session and, when AnvilID advertises an end_session_endpoint,
// continues to RP-initiated logout so the AnvilID session ends too.
func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	var idToken string
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		idToken = a.sessions[c.Value].IDToken
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	a.clearCookie(w, sessionCookie)

	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := a.provider.Claims(&meta); err == nil && meta.EndSession != "" && idToken != "" {
		u := meta.EndSession + "?" + url.Values{
			"id_token_hint":            {idToken},
			"post_logout_redirect_uri": {a.baseURL + "/"},
		}.Encode()
		http.Redirect(w, r, u, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) secure() bool { return strings.HasPrefix(a.baseURL, "https://") }

func (a *app) setTempCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: 600, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: a.secure(),
	})
}

func (a *app) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: a.secure(),
	})
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func mustEnv(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatal(errors.New(name + " is required"))
	}
	return v
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
