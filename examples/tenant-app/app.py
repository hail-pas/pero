"""Minimal confidential OIDC/BFF integration for Pero, including tenant switching and sync."""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
from functools import lru_cache
from html import escape
from urllib.parse import quote_plus, urlencode, urlsplit

import jwt
import redis
import requests
from flask import Flask, abort, make_response, redirect, request, url_for
from jwt import PyJWKClient

ISSUER = os.environ["PERO_ISSUER"]
BASE_URL = ISSUER.rstrip("/")


def secure_endpoint(url):
    endpoint = urlsplit(url)
    if endpoint.scheme == "https" and endpoint.hostname:
        return True
    if endpoint.scheme == "http" and endpoint.hostname in ("localhost", "127.0.0.1", "::1"):
        return False
    raise ValueError("OIDC endpoints must use HTTPS or loopback HTTP")


secure_endpoint(ISSUER)
CLIENT_ID = os.environ["PERO_CLIENT_ID"]
CLIENT_SECRET = os.environ["PERO_CLIENT_SECRET"]
# OAuth client_secret_basic uses form-encoded credentials before HTTP Basic.
CLIENT_AUTH = (quote_plus(CLIENT_ID), quote_plus(CLIENT_SECRET))
REDIRECT_URI = os.environ.get("PERO_REDIRECT_URI", "http://127.0.0.1:8092/callback")
REDIS_URL = os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")
SCOPES = os.environ.get("PERO_SCOPES", "openid profile email")
SECURE_COOKIE = secure_endpoint(REDIRECT_URI)
APP_NAMESPACE = hashlib.sha256(json.dumps([ISSUER, CLIENT_ID]).encode()).hexdigest()
PREFIX = f"pero-demo:{APP_NAMESPACE}:"
COOKIE = f"pero_demo_{APP_NAMESPACE}"
FLOW_COOKIE = COOKIE + "_flow"
store = redis.from_url(REDIS_URL, decode_responses=True)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384


def request_json(method, url, **kwargs):
    response = requests.request(method, url, timeout=10, allow_redirects=False, **kwargs)
    if not 200 <= response.status_code < 300:
        raise requests.HTTPError("Unexpected Pero response", response=response)
    return response.json() if response.content else {}


@app.errorhandler(requests.RequestException)
@app.errorhandler(jwt.PyJWKClientConnectionError)
@app.errorhandler(redis.RedisError)
def dependency_unavailable(_error):
    return "Service temporarily unavailable", 503


@app.errorhandler(jwt.PyJWTError)
def invalid_token(_error):
    return "Invalid token", 400


@lru_cache(maxsize=1)
def discovery():
    body = request_json("GET", BASE_URL + "/.well-known/openid-configuration")
    if body["issuer"] != ISSUER:
        raise RuntimeError("Unexpected issuer")
    return body


@lru_cache(maxsize=1)
def jwks():
    return PyJWKClient(discovery()["jwks_uri"])


def cookie_id(name=COOKIE):
    value = request.cookies.get(name, "")
    return value if re.fullmatch(r"[a-zA-Z0-9_-]{43}", value) else None


def session_key(sid):
    return PREFIX + "session:" + sid


def current_session():
    sid = cookie_id()
    raw = store.get(session_key(sid)) if sid else None
    return (sid, json.loads(raw)) if raw else (sid, None)


def client_post(endpoint, form):
    return request_json("POST", discovery()[endpoint], data=form, auth=CLIENT_AUTH)


def tenant_choices(data):
    return request_json("GET", BASE_URL + "/api/tenants/choices",
                        headers={"Authorization": "Bearer " + data["access_token"]})["rows"]


def introspect(data):
    value = client_post("introspection_endpoint", {"token": data["access_token"]})
    if not value.get("active") or value.get("client_id") != CLIENT_ID:
        return None
    if (value.get("sub") != data["sub"] or value.get("tenant_id") != data["tenant_id"]
            or not data.get("sid") or value.get("sid") != data["sid"]):
        return None
    return value


def set_cookie(response, name, value, max_age):
    response.set_cookie(name, value, httponly=True, secure=SECURE_COOKIE,
                        samesite="Lax", max_age=max_age, path="/")
    return response


def start_login(tenant=None, create=False):
    previous_sid = cookie_id()
    browser_nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    store.setex(PREFIX + "flow:" + state, 600, json.dumps(
        {"browser_nonce": browser_nonce, "previous_sid": previous_sid, "verifier": verifier, "nonce": nonce,
         "tenant_id": tenant, "create": create}))
    params = {
        "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
        "scope": SCOPES, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if tenant:
        params["tenant_id"] = tenant
    if create:
        params["prompt"] = "create"
    return set_cookie(redirect(discovery()["authorization_endpoint"] + "?" + urlencode(params)),
                      FLOW_COOKIE, browser_nonce, 600)


@app.get("/login")
def login():
    tenant = request.args.get("tenant_id")
    if tenant and not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", tenant):
        abort(400)
    status = request.args.get("enrollment_status")
    if status in ("cancelled", "expired"):
        message = "Registration cancelled." if status == "cancelled" else "Registration authorization expired."
        return ('<p>' + message + '</p><a href="' + escape(url_for("login", tenant_id=tenant)) + '">Sign in</a> · '
                '<a href="/register">Start registration</a>')
    # Use the existing CSRF-protected switch when a signed-in user follows an invitation.
    _sid, data, _status = verified()
    if data:
        if tenant and tenant != data["tenant_id"]:
            return ('<form method="post" action="/switch">'
                    '<input type="hidden" name="csrf" value="' + escape(data["csrf"]) + '">'
                    '<input type="hidden" name="tenant" value="' + escape(tenant) + '">'
                    '<button type="submit">Continue to the invited workspace</button></form>')
        return redirect("/")
    return start_login(tenant)


@app.get("/register")
def register():
    _sid, data, _status = verified()
    return redirect("/") if data else start_login(create=True)


@app.get("/callback")
def callback():
    state = request.args.get("state", "")
    if not state:
        return ("Missing authorization state", 400)
    key = PREFIX + "flow:" + state
    value = store.get(key)
    if not value:
        return ("Expired authorization", 400)
    flow = json.loads(value)
    if cookie_id(FLOW_COOKIE) != flow["browser_nonce"] or cookie_id() != flow["previous_sid"]:
        return ("Browser session changed", 403)
    if not store.getdel(key):
        return ("Expired authorization", 400)
    if error := request.args.get("error"):
        response = (redirect(url_for("login", enrollment_status="cancelled", tenant_id=flow["tenant_id"]))
                    if error == "access_denied" and flow["create"]
                    else make_response("Authorization declined", 400))
        response.delete_cookie(FLOW_COOKIE, path="/")
        return response
    if not request.args.get("code"):
        return ("Missing authorization code", 400)
    tokens = client_post("token_endpoint", {
        "grant_type": "authorization_code", "code": request.args["code"],
        "redirect_uri": REDIRECT_URI, "code_verifier": flow["verifier"],
    })
    id_token = tokens["id_token"]
    header = jwt.get_unverified_header(id_token)
    if header.get("alg") != "RS256":
        abort(401)
    claims = jwt.decode(id_token, jwks().get_signing_key_from_jwt(id_token).key,
                        algorithms=["RS256"], issuer=ISSUER, audience=CLIENT_ID,
                        options={"require": ["iss", "sub", "aud", "exp", "iat"]})
    if claims.get("nonce") != flow["nonce"] or not claims.get("sid"):
        abort(401)
    access_hash = base64.urlsafe_b64encode(
        hashlib.sha256(tokens["access_token"].encode()).digest()[:16]).rstrip(b"=").decode()
    if claims.get("at_hash") != access_hash:
        abort(401)
    snapshot = client_post("introspection_endpoint", {"token": tokens["access_token"]})
    if (not snapshot.get("active") or snapshot.get("client_id") != CLIENT_ID
            or snapshot.get("sub") != claims["sub"] or snapshot.get("sid") != claims["sid"]
            or not snapshot.get("tenant_id") or snapshot["tenant_id"] != claims.get("tenant_id")
            or (flow.get("tenant_id") and snapshot["tenant_id"] != flow["tenant_id"])):
        abort(403)
    session = {
        "access_token": tokens["access_token"],
        "refresh_token": tokens.get("refresh_token"),
        "id_token": id_token, "sub": claims["sub"], "sid": claims["sid"],
        "tenant_id": snapshot["tenant_id"],
        "csrf": secrets.token_urlsafe(32),
    }
    sid = secrets.token_urlsafe(32)
    with store.pipeline() as txn:
        txn.setex(session_key(sid), 7 * 24 * 3600, json.dumps(session))
        if previous_sid := flow["previous_sid"]:
            txn.delete(session_key(previous_sid))
        txn.execute()
    response = set_cookie(redirect("/"), COOKIE, sid, 7 * 24 * 3600)
    response.delete_cookie(FLOW_COOKIE, path="/")
    return response


def verified():
    sid, data = current_session()
    if not data:
        return sid, None, None
    status = introspect(data)
    if status is None:
        store.delete(session_key(sid))
        return sid, None, None
    return sid, data, status


@app.get("/")
def home():
    _sid, data, status = verified()
    if not data:
        return '<a href="/login">Sign in with Pero</a> · <a href="/register">Create an account</a>'
    rows = tenant_choices(data)
    body = "<h1>Pero connected application</h1>"
    body += "<p>User: " + escape(status["sub"]) + "</p>"
    body += "<p>Current tenant: " + escape(status["tenant_id"]) + "</p>"
    body += "<p>Tenant kind: " + escape(str(status.get("tenant_kind", ""))) + "</p>"
    body += "<p>Membership role: " + escape(str(status.get("membership_role", ""))) + "</p>"
    body += "<h2>Switch workspace</h2>"
    for row in rows:
        body += (
            '<form method="post" action="/switch">'
            '<input type="hidden" name="csrf" value="' + escape(data["csrf"]) + '">'
            '<input type="hidden" name="tenant" value="' + escape(row["id"]) + '">'
            '<button type="submit">' + escape(row["name"]) + '</button></form>'
        )
    body += '<form method="post" action="/logout"><input type="hidden" name="csrf" value="' + escape(data["csrf"]) + '"><button>Sign out</button></form>'
    return body


@app.post("/switch")
def switch():
    _sid, data, _status = verified()
    if not data:
        return redirect("/login")
    if not secrets.compare_digest(request.form.get("csrf", ""), data["csrf"]):
        abort(403)
    tenant = request.form.get("tenant", "")
    if not re.fullmatch(r"[a-f0-9-]{36}", tenant):
        abort(400)
    if tenant not in {row["id"] for row in tenant_choices(data)}:
        abort(403)
    return start_login(tenant)


@app.post("/logout")
def logout():
    sid, data = current_session()
    if not data or not secrets.compare_digest(request.form.get("csrf", ""), data["csrf"]):
        abort(403)
    # This revokes the application's grant; a failure must not hide the token locally.
    client_post("revocation_endpoint", {"token": data.get("refresh_token") or data["access_token"]})
    store.delete(session_key(sid))
    response = redirect(discovery()["end_session_endpoint"] + "?" + urlencode({
        "id_token_hint": data["id_token"],
    }))
    response.delete_cookie(COOKIE, path="/")
    return response


def verify_event(token):
    header = jwt.get_unverified_header(token)
    if header.get("typ") != "pero-account-sync+jwt" or header.get("alg") != "RS256":
        abort(401)
    event = jwt.decode(token, jwks().get_signing_key_from_jwt(token).key,
                       algorithms=["RS256"], issuer=ISSUER, audience=CLIENT_ID,
                       options={"require": ["iss", "aud", "sub", "exp", "iat", "jti", "event", "occurred_at"]})
    if "nonce" in event or event["iat"] < time.time() - 180 or event["event"] not in {
        "sync.requested", "account.updated", "account.status_changed", "account.deleted",
        "membership.granted", "membership.revoked", "tenant.membership.changed",
    }:
        abort(400)
    return event


def snapshot(path, params):
    return request_json("POST", BASE_URL + path, data=params, auth=CLIENT_AUTH)


@app.post("/account-sync")
def account_sync():
    event = verify_event(request.form.get("event_token", ""))
    sub = event["sub"]
    seen = PREFIX + "seen:" + event["jti"]
    if event["event"] == "tenant.membership.changed":
        tenant = event.get("tenant_id")
        if not tenant:
            abort(400)
        lookups = [
            (PREFIX + "membership:" + tenant + ":" + sub, "/api/tenants/membership/sync",
             {"sub": sub, "tenant_id": tenant}),
            (PREFIX + "tenant:" + tenant, "/api/tenants/sync", {"tenant_id": tenant}),
        ]
    else:
        lookups = [(PREFIX + "account:" + sub, "/api/accounts/sync", {"sub": sub})]
    with store.pipeline() as txn:
        txn.watch(seen, *(key for key, _, _ in lookups))
        if txn.exists(seen):
            return "", 200
        projections = {key: json.dumps(snapshot(path, params)) for key, path, params in lookups}
        txn.multi()
        txn.mset(projections)
        txn.setex(seen, 3 * 24 * 3600, "1")
        txn.incr(PREFIX + "projection-revision")
        txn.execute()
    return "", 200


def reconcile():
    """Full keyset catch-up after webhook downtime or first integration."""
    for url, cursor in [
        ("/api/accounts/sync/list", ["after_user_id"]),
        ("/api/tenants/list", ["after_tenant_id"]),
        ("/api/tenants/membership/list", ["after_tenant_id", "after_user_id"]),
    ]:
        params = {}
        while True:
            with store.pipeline() as txn:
                # Retry this cursor if a concurrent webhook changed the projection.
                txn.watch(PREFIX + "projection-revision")
                data = snapshot(url, params)
                txn.multi()
                for row in data["rows"]:
                    if url.startswith("/api/accounts"):
                        key = PREFIX + "account:" + row["sub"]
                    elif url.endswith("membership/list"):
                        key = PREFIX + "membership:" + row["tenant_id"] + ":" + row["sub"]
                    else:
                        key = PREFIX + "tenant:" + row["tenant_id"]
                    txn.set(key, json.dumps(row))
                txn.incr(PREFIX + "projection-revision")
                try:
                    txn.execute()
                except redis.WatchError:
                    continue
            if not data["next"]:
                break
            params = ({cursor[0]: data["next"]} if len(cursor) == 1 else {
                "after_tenant_id": data["next"]["tenant_id"],
                "after_user_id": data["next"]["user_id"],
            })


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "reconcile":
        reconcile()
    else:
        app.run(host="127.0.0.1", port=8092, debug=False)
