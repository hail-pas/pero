"""Mount behind HTTPS; replace the stored projection with your application's account update."""
import json
import os
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

import jwt
import redis
from flask import Flask, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384
issuer = os.environ["OIDC_ISSUER"]
client_id = os.environ["OIDC_CLIENT_ID"]
client_secret = os.environ["OIDC_CLIENT_SECRET"]
if not issuer.startswith("https://"):
    raise ValueError("OIDC_ISSUER must use HTTPS")
jwks = jwt.PyJWKClient(issuer.rstrip("/") + "/api/oauth2/jwks", timeout=5, lifespan=60)
store = redis.Redis.from_url(os.environ["REDIS_URL"], socket_connect_timeout=3, socket_timeout=3)
prefix = f"rp:{json.dumps([issuer, client_id])}:"
PROJECTION_TTL = 7 * 24 * 3600
events = {
    "sync.requested", "account.updated", "account.status_changed",
    "account.deleted", "membership.granted", "membership.revoked",
    "tenant.membership.changed",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward client credentials to another endpoint.


http = build_opener(NoRedirect())


@app.post("/account-sync")
def synchronize():
    token = request.form.get("event_token", "")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("typ") != "pero-account-sync+jwt" or header.get("alg") != "RS256":
            return "invalid token type", 400
        claims = jwt.decode(
            token, jwks.get_signing_key_from_jwt(token).key,
            algorithms=["RS256"], audience=client_id, issuer=issuer, leeway=30,
            options={"strict_aud": True, "require": ["iss", "aud", "sub", "iat", "exp", "jti", "event", "occurred_at"]},
        )
        if "nonce" in claims or claims["event"] not in events or claims["iat"] < time.time() - 180:
            return "invalid event", 400
        sub, jti = str(uuid.UUID(claims["sub"])), str(uuid.UUID(claims["jti"]))
        if claims["event"] == "tenant.membership.changed":
            uuid.UUID(claims["tenant_id"])
            return "", 200  # Account-only receiver; account changes arrive separately.
    except jwt.PyJWKClientConnectionError:
        return "keys unavailable", 503
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        return "invalid event token", 400

    try:
        account = prefix + "account:" + sub
        seen = prefix + "sync-event:" + jti
        with store.pipeline() as transaction:
            # Reject a stale snapshot if another delivery commits during the fetch.
            transaction.watch(account, seen)
            if transaction.exists(seen):
                return "", 200
            body = urlencode({"sub": sub, "client_id": client_id, "client_secret": client_secret}).encode()
            with http.open(Request(issuer.rstrip("/") + "/api/accounts/sync", data=body), timeout=10) as response:
                body = response.read(2 * 1024 * 1024 + 1)
                if len(body) > 2 * 1024 * 1024:
                    return "invalid snapshot", 503
                snapshot = json.loads(body)
            if not isinstance(snapshot, dict) or snapshot.get("sub") != sub or type(snapshot.get("active")) is not bool:
                return "invalid snapshot", 503
            if not snapshot["active"]:
                snapshot["profile"] = {}
            transaction.multi()
            transaction.set(account, json.dumps(snapshot), ex=PROJECTION_TTL)
            transaction.set(seen, "1", ex=172800)
            transaction.execute()
    except (HTTPError, URLError, TimeoutError, ValueError, KeyError, redis.RedisError):
        return "synchronization unavailable", 503
    return "", 200
