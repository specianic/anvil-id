"""Minimal FastAPI app that signs a user in with AnvilID through Authlib.

Authorization code flow with PKCE (S256), state and nonce. Authlib validates the ID token
against the issuer's metadata and JWKS; the page then shows the email from UserInfo.

Configuration (environment):
  ANVILID_ISSUER         issuer URL, e.g. http://localhost:8080 (required)
  ANVILID_CLIENT_ID      client id, e.g. example-fastapi (required)
  ANVILID_CLIENT_SECRET  client secret (required)
  APP_BASE_URL           this app's URL [default: http://localhost:8000]; the redirect URI is
                         APP_BASE_URL + /callback and must be registered on the client exactly
  SESSION_SECRET         key that signs the session cookie [default: random per process]
"""

import html
import os
import secrets

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware


def required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"{name} is required (see README.md)")
    return value


ISSUER = required("ANVILID_ISSUER").rstrip("/")
CLIENT_ID = required("ANVILID_CLIENT_ID")
CLIENT_SECRET = required("ANVILID_CLIENT_SECRET")
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")
REDIRECT_URI = f"{APP_BASE_URL}/callback"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
# Authlib keeps state, nonce and the PKCE verifier in this signed session cookie until the
# callback. A random key per process means a restart signs everyone out, which is fine here.
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("SESSION_SECRET") or secrets.token_hex(32),
    same_site="lax",
    https_only=APP_BASE_URL.startswith("https://"),
)

oauth = OAuth()
oauth.register(
    "anvilid",
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
)


def page(body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>FastAPI + AnvilID</title>"
        f"</head><body>{body}</body></html>"
    )


@app.get("/")
async def home(request: Request) -> HTMLResponse:
    user = request.session.get("user")
    if user:
        who = html.escape(user.get("email") or user.get("sub", ""))
        return page(f"<p>Signed in as {who}</p><p><a href=\"/logout\">Log out</a></p>")
    return page("<p>Not signed in.</p><p><a href=\"/login\">Log in with AnvilID</a></p>")


@app.get("/login")
async def login(request: Request):
    return await oauth.anvilid.authorize_redirect(request, REDIRECT_URI)


@app.get("/callback")
async def callback(request: Request):
    try:
        # Exchanges the code (client_secret_basic + code_verifier) and validates the ID token
        # (signature, iss, aud, exp, nonce).
        token = await oauth.anvilid.authorize_access_token(request)
        userinfo = await oauth.anvilid.userinfo(token=token)
    except OAuthError as e:
        return page(f"<p>Sign-in failed: {html.escape(e.error or 'error')}</p>"
                    "<p><a href=\"/\">Back</a></p>")
    request.session["user"] = {"sub": userinfo.get("sub"), "email": userinfo.get("email")}
    return RedirectResponse("/", status_code=303)


@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)
