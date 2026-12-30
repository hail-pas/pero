"""Minimal confidential OIDC/BFF integration for Pero, including tenant switching and sync."""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import uuid
from functools import lru_cache
from html import escape
from threading import local
from urllib.parse import quote_plus, urlencode, urlsplit

import jwt
import redis
import requests
from flask import Flask, abort, make_response, redirect, request, url_for
from jwt import PyJWKClient
from werkzeug.exceptions import ServiceUnavailable

ISSUER = os.environ["PERO_ISSUER"]
BASE_URL = ISSUER.rstrip("/")


def secure_endpoint(url):
    if not url.isascii() or any(c.isspace() or c in "@?#\\" for c in url):
        raise ValueError("Unexpected URI components")
    endpoint = urlsplit(url)
    if endpoint.port == 0 or not url.isprintable():
        raise ValueError("Unexpected URI components")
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
COOKIE = ("__Host-" if SECURE_COOKIE else "") + f"pero_demo_{APP_NAMESPACE}"
FLOW_COOKIE = COOKIE + "_flow"
FLOW_TTL = 600
SESSION_TTL = 7 * 24 * 3600
PROJECTION_TTL = 7 * 24 * 3600
REVISION = PREFIX + "projection-revision"
store = redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=3, socket_connect_timeout=3)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384


@app.after_request
def response_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


class PeroError(requests.RequestException):
    def __init__(self, status, error):
        super().__init__("Unexpected Pero response")
        self.status, self.error = status, error


_transport = local()


def issuer_http():
    # Reuse connections within a worker. Credentials always come from this call.
    if not hasattr(_transport, "session"):
        _transport.session = requests.Session()
        _transport.session.trust_env = False
    _transport.session.cookies.clear()
    return _transport.session


def request_json(method, url, **kwargs):
    # Keep the response bounded even for compressed or chunked bodies.
    deadline = time.monotonic() + 10
    with issuer_http().request(method, url, timeout=10, stream=True, allow_redirects=False, **kwargs) as response:
        body = bytearray()
        for chunk in response.iter_content(16384):
            if len(body) + len(chunk) > 2 * 1024 * 1024 or time.monotonic() >= deadline:
                abort(503)
            body.extend(chunk)
    try:
        data = json.loads(body) if body else {}
    except (ValueError, RecursionError):
        abort(503)
    if not isinstance(data, dict):
        abort(503)
    if not 200 <= response.status_code < 300:
        raise PeroError(response.status_code, data.get("error"))
    return data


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
    if body.get("issuer") != ISSUER:
        abort(503)
    for key in ("token_endpoint", "introspection_endpoint", "authorization_endpoint",
                "end_session_endpoint", "revocation_endpoint", "jwks_uri"):
        if not isinstance(body.get(key), str) or not body[key].startswith(BASE_URL + "/"):
            abort(503)
        try:
            secure_endpoint(body[key])
        except ValueError:
            abort(503)
    return body


@lru_cache(maxsize=1)
def jwks():
    return PyJWKClient(discovery()["jwks_uri"], timeout=5, lifespan=60)


def cookie_id(name=COOKIE):
    value = request.cookies.get(name, "")
    return value if re.fullmatch(r"[a-zA-Z0-9_-]{43}", value) else None


def session_key(sid):
    return PREFIX + "session:" + sid


def current_session():
    sid = cookie_id()
    raw = store.get(session_key(sid)) if sid else None
    return (sid, json.loads(raw)) if raw else (sid, None)


def linked_index(txn, sid, data):
    index = PREFIX + "rp:" + data["sid"]
    txn.watch(index)
    return index if txn.get(index) == sid else None


def end_session(sid, data, *, signed_out=False):
    with store.pipeline() as txn:
        index = linked_index(txn, sid, data)
        txn.multi()
        txn.delete(session_key(sid))
        if index:
            txn.delete(index)
        if signed_out:
            txn.setex(PREFIX + "signed-out:" + sid, FLOW_TTL, "1")
        txn.execute()


def client_post(endpoint, form):
    return request_json("POST", discovery()[endpoint], data=form, auth=CLIENT_AUTH)


def tenant_choices(data):
    rows = request_json("GET", BASE_URL + "/api/tenants/choices",
                        headers={"Authorization": "Bearer " + data["access_token"]}).get("rows")
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get("id"), str)
                                             and isinstance(row.get("name"), str) for row in rows):
        abort(503)
    return rows


def introspect(data):
    value = client_post("introspection_endpoint", {"token": data["access_token"]})
    if type(value.get("active")) is not bool:
        abort(503)
    if (not value["active"] or value.get("client_id") != CLIENT_ID
            or value.get("aud") != CLIENT_ID or value.get("iss") != ISSUER):
        return None
    if (value.get("sub") != data["sub"] or value.get("tenant_id") != data["tenant_id"]
            or not data.get("sid") or value.get("sid") != data["sid"]):
        return None
    if type(value.get("exp")) is not int or value["exp"] <= time.time():
        abort(503)
    return value


def set_cookie(response, name, value, max_age):
    response.set_cookie(name, value, httponly=True, secure=SECURE_COOKIE,
                        samesite="Lax", max_age=max_age, path="/")
    return response


def start_login(tenant=None, create=False, *, subject=None, step_up=False):
    previous_sid = cookie_id()
    browser_nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    store.setex(PREFIX + "flow:" + state, FLOW_TTL, json.dumps(
        {"browser_nonce": browser_nonce, "previous_sid": previous_sid, "verifier": verifier, "nonce": nonce,
         "tenant_id": tenant, "create": create, "subject": subject, "step_up": step_up,
         "started_at": int(time.time())}))
    params = {
        "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
        "scope": SCOPES, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if tenant:
        params["tenant_id"] = tenant
    if create:
        params["prompt"] = "create"
    if step_up:
        params["prompt"] = "mfa"
    return set_cookie(redirect(discovery()["authorization_endpoint"] + "?" + urlencode(params)),
                      FLOW_COOKIE, browser_nonce, FLOW_TTL)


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
    if (not re.fullmatch(r"[a-zA-Z0-9_-]{43}", state)
            or any(len(request.args.getlist(k)) > 1 for k in ("state", "code", "error", "iss"))
            or request.args.get("iss", ISSUER) != ISSUER
            or ("error" in request.args) == ("code" in request.args)):
        return ("Invalid authorization response", 400)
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
        response.delete_cookie(FLOW_COOKIE, secure=SECURE_COOKIE)
        return response
    if not request.args.get("code"):
        return ("Missing authorization code", 400)
    tokens = client_post("token_endpoint", {
        "grant_type": "authorization_code", "code": request.args["code"],
        "redirect_uri": REDIRECT_URI, "code_verifier": flow["verifier"],
    })
    if (not all(isinstance(tokens.get(k), str) and tokens[k] for k in ("id_token", "access_token"))
            or ("refresh_token" in tokens and not isinstance(tokens["refresh_token"], str))):
        abort(503)
    id_token = tokens["id_token"]
    header = jwt.get_unverified_header(id_token)
    if header.get("alg") != "RS256" or header.get("typ") != "JWT":
        abort(401)
    claims = jwt.decode(id_token, jwks().get_signing_key_from_jwt(id_token).key,
                        algorithms=["RS256"], issuer=ISSUER, audience=CLIENT_ID,
                        options={"require": ["iss", "sub", "aud", "exp", "iat"]})
    if (claims.get("nonce") != flow["nonce"] or claims["aud"] != CLIENT_ID
            or not all(isinstance(claims.get(k), str) and claims[k] for k in ("sid", "sub", "tenant_id"))):
        abort(401)
    for name, value in (("at_hash", tokens["access_token"]), ("c_hash", request.args["code"])):
        digest = base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()[:16]).rstrip(b"=").decode()
        if claims.get(name) != digest:
            abort(401)
    session = {
        "access_token": tokens["access_token"], "refresh_token": tokens.get("refresh_token"),
        "sub": claims["sub"], "sid": claims["sid"], "tenant_id": claims.get("tenant_id"),
        "csrf": secrets.token_urlsafe(32),
    }
    snapshot = introspect(session)
    if not snapshot or (flow["tenant_id"] and session["tenant_id"] != flow["tenant_id"]):
        abort(403)
    if flow.get("subject") and session["sub"] != flow["subject"]:
        abort(403)
    if flow.get("step_up"):
        verified_at, lifetime = snapshot.get("mfa_verified_at"), snapshot.get("mfa_valid_for_seconds")
        if (snapshot.get("mfa_verified") is not True or type(verified_at) is not int
                or verified_at < flow["started_at"]
                or type(lifetime) is not int or not 0 <= time.time() - verified_at < min(300, lifetime)):
            abort(403)
    session["refresh_at"] = refresh_threshold(snapshot["exp"])
    sid = secrets.token_urlsafe(32)
    revoked = PREFIX + "revoked:" + session["sid"]
    index = PREFIX + "rp:" + session["sid"]
    with store.pipeline() as txn:
        # A logout delivered before the callback wins. Keep a single current
        # local session per RP sid with an index that never outlives its TTL.
        # A workspace switch or MFA can issue a different RP sid. Honor a
        # concurrent explicit logout even when it revoked only the old sid.
        blockers = [revoked]
        if flow["previous_sid"]:
            blockers.append(PREFIX + "signed-out:" + flow["previous_sid"])
        txn.watch(index, *blockers)
        if txn.exists(*blockers):
            abort(403)
        prior = txn.get(index)
        previous = flow["previous_sid"]
        previous_index = None
        if previous and previous != prior and (raw := txn.get(session_key(previous))):
            previous_index = linked_index(txn, previous, json.loads(raw))
        txn.multi()
        if previous_index:
            txn.delete(previous_index)
        for old in (prior, previous):
            if old:
                txn.delete(session_key(old))
        txn.setex(session_key(sid), SESSION_TTL, json.dumps(session))
        txn.setex(index, SESSION_TTL, sid)
        txn.execute()
    response = set_cookie(redirect("/"), COOKIE, sid, SESSION_TTL)
    response.delete_cookie(FLOW_COOKIE, secure=SECURE_COOKIE)
    return response


def refresh_threshold(expiry):
    # Leave at most 30 seconds of headroom. A short-lived or expiring
    # temporary grant must not cause a rotation on every protected request.
    return expiry - min(30, max(0, expiry - time.time()) // 5)


def needs_refresh(data):
    return data.get("refresh_token") and time.time() >= data.get("refresh_at", 0)


def rotation_lock(key):
    return store.lock(key + ":refresh", timeout=30, blocking_timeout=3)


def refresh(sid):
    key = session_key(sid)
    with rotation_lock(key):
        raw = store.get(key)
        if not raw:
            return None
        data = json.loads(raw)
        if not needs_refresh(data):
            # We hold the lock now. A prior worker that left a reservation
            # cannot safely retry it. Avoid locking every remaining request.
            if data.pop("rotating", False) and not store.set(key, json.dumps(data), xx=True, keepttl=True):
                return None
            return data
        # Reserve once before the network call. A lost response may mean the
        # old token was consumed. Never replay it after a timeout or crash.
        old = data.pop("refresh_token")
        data["rotating"] = True
        if not store.set(key, json.dumps(data), xx=True, keepttl=True):
            return None
        try:
            result = client_post("token_endpoint", {"grant_type": "refresh_token", "refresh_token": old})
        except PeroError as exc:
            if exc.status == 400 and exc.error == "invalid_grant":
                end_session(sid, data)
                return None
            if exc.status == 503 and exc.error == "temporarily_unavailable":
                store.set(key, raw, xx=True, keepttl=True)
            raise
        if (not all(isinstance(result.get(k), str) and result[k] for k in ("access_token", "refresh_token"))
                or result["refresh_token"] == old or type(result.get("expires_in")) is not int
                or result["expires_in"] <= 0):
            abort(503)
        del data["rotating"]
        data.update(access_token=result["access_token"], refresh_token=result["refresh_token"],
                    refresh_at=refresh_threshold(time.time() + result["expires_in"]))
        # Logout, workspace switch or expiry during renewal must win.
        return data if store.set(key, json.dumps(data), xx=True, keepttl=True) else None


def verified():
    sid, data = current_session()
    if data and (data.get("rotating") or needs_refresh(data)):
        data = refresh(sid)
    if not data:
        return sid, None, None
    status = introspect(data)
    if status is None:
        end_session(sid, data)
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
    for path, label in (("/step-up", "Verify MFA"), ("/local-logout", "Sign out here"), ("/logout", "Sign out of Pero")):
        body += (f'<form method="post" action="{path}"><input type="hidden" name="csrf" value="'
                 + escape(data["csrf"]) + f'"><button>{label}</button></form>')
    return body


def require_csrf(data):
    value = request.form.get("csrf", "")
    if not data or not value.isascii() or not secrets.compare_digest(value, data["csrf"]):
        abort(403)


@app.post("/switch")
def switch():
    _sid, data, _status = verified()
    if not data:
        return redirect("/login")
    require_csrf(data)
    tenant = request.form.get("tenant", "")
    if not re.fullmatch(r"[a-f0-9-]{36}", tenant):
        abort(400)
    if tenant not in {row["id"] for row in tenant_choices(data)}:
        abort(403)
    return start_login(tenant, subject=data["sub"])


@app.post("/step-up")
def step_up():
    _, data, _ = verified()
    require_csrf(data)
    return start_login(data["tenant_id"], subject=data["sub"], step_up=True)


@app.post("/local-logout")
@app.post("/logout")
def logout():
    sid, data = current_session()
    require_csrf(data)
    if request.path == "/logout":
        # Capture the latest grant under the rotation lock. Local logout must
        # also win against late callbacks when the issuer is unavailable.
        try:
            with rotation_lock(session_key(sid)):
                _, current = current_session()
                end_session(sid, data, signed_out=True)
            if current:
                token = current.get("refresh_token") or current["access_token"]
                client_post("revocation_endpoint", {"token": token})
            # Confirm SSO logout without exposing ID tokens in browser URLs.
            response = redirect(discovery()["end_session_endpoint"])
        except (requests.RequestException, ServiceUnavailable, redis.exceptions.LockError) as error:
            if isinstance(error, redis.exceptions.LockError):
                # A slow rotation can outlast our lock wait. Its conditional
                # Redis write cannot recreate a session that has been removed.
                end_session(sid, data, signed_out=True)
            response = make_response(
                "Signed out here. Pero sign-out could not be confirmed. Sign out in Pero directly.", 503)
    else:
        end_session(sid, data, signed_out=True)
        response = redirect("/")
    response.delete_cookie(COOKIE, secure=SECURE_COOKIE)
    response.delete_cookie(FLOW_COOKIE, secure=SECURE_COOKIE)
    return response


def signed_event(field, token_type, required):
    token = request.form.get(field, "")
    header = jwt.get_unverified_header(token)
    if header.get("typ") != token_type or header.get("alg") != "RS256":
        abort(400)
    claims = jwt.decode(token, jwks().get_signing_key_from_jwt(token).key,
                        algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER,
                        options={"strict_aud": True, "require": ["iss", "aud", "iat", "exp", "jti", "sub", *required]})
    if "nonce" in claims or type(claims["iat"]) is not int or claims["iat"] < time.time() - 180:
        abort(400)
    try:
        for key in ("jti", "sub", "sid", "tenant_id"):
            if claims.get(key) is not None and str(uuid.UUID(str(claims[key]))) != claims[key]:
                abort(400)
    except ValueError:
        abort(400)
    return claims


@app.post("/backchannel-logout")
def backchannel_logout():
    claims = signed_event("logout_token", "logout+jwt", ("sid", "events"))
    if claims["events"] != {"http://schemas.openid.net/event/backchannel-logout": {}}:
        abort(400)
    sid, jti = claims["sid"], claims["jti"]
    index, seen = PREFIX + "rp:" + sid, PREFIX + "logout:" + jti
    with store.pipeline() as txn:
        txn.watch(index, seen)
        if txn.exists(seen):
            return "", 200
        local = txn.get(index)
        txn.multi()
        if local:
            txn.delete(session_key(local))
        txn.delete(index)
        txn.setex(PREFIX + "revoked:" + sid, 172800, "1")
        txn.setex(seen, 172800, "1")
        txn.execute()
    return "", 200


def snapshot(path, params):
    return request_json("POST", BASE_URL + path, data=params, auth=CLIENT_AUTH)


def save_projections(txn, projections):
    # Both event delivery and reconciliation replace complete snapshots.
    # Never retain a previous profile on an inactive account.
    for key, row in projections:
        if type(row.get("active")) is not bool:
            raise PeroError(503, "invalid_snapshot")
        if not row["active"] and "profile" in row:
            row = dict(row, profile={})
        txn.setex(key, PROJECTION_TTL, json.dumps(row))
    txn.incr(REVISION)
    txn.expire(REVISION, PROJECTION_TTL)
    txn.execute()


@app.post("/account-sync")
def account_sync():
    event = signed_event("event_token", "pero-account-sync+jwt", ("event", "occurred_at"))
    if event["event"] not in (
        "sync.requested", "account.updated", "account.status_changed", "account.deleted",
        "membership.granted", "membership.revoked", "tenant.membership.changed",
    ):
        abort(400)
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
        projections = []
        for key, path, params in lookups:
            row = snapshot(path, params)
            if any(row.get(k) != value for k, value in params.items()):
                abort(503)
            projections.append((key, row))
        txn.multi()
        txn.setex(seen, 3 * 24 * 3600, "1")
        save_projections(txn, projections)
    return "", 200


def reconcile():
    """Full keyset catch-up after webhook downtime or first integration."""
    for url, kind, fields in [
        ("/api/accounts/sync/list", "account", ("sub",)),
        ("/api/tenants/list", "tenant", ("tenant_id",)),
        ("/api/tenants/membership/list", "membership", ("tenant_id", "sub")),
    ]:
        params = {}
        while True:
            with store.pipeline() as txn:
                txn.watch(REVISION)
                data = snapshot(url, params)
                rows = ((PREFIX + kind + ":" + ":".join(row[field] for field in fields), row)
                        for row in data["rows"])
                txn.multi()
                try:
                    save_projections(txn, rows)
                except redis.WatchError:
                    continue  # Retry this page if an event won the race.
            cursor = data["next"]
            if not cursor:
                break
            if kind == "membership":
                params = {"after_tenant_id": cursor["tenant_id"], "after_user_id": cursor["user_id"]}
            else:
                params = {"after_user_id" if kind == "account" else "after_tenant_id": cursor}


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "reconcile":
        reconcile()
    else:
        import logging
        # The default development access log includes the callback query.
        logging.getLogger("werkzeug").setLevel(logging.WARNING)
        app.run(host="127.0.0.1", port=8092, debug=False)
