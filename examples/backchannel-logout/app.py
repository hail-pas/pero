"""RP example: mount behind HTTPS and use the same Redis store as app sessions."""
import json
import os
import time
import uuid

import jwt
import redis
from flask import Flask, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384
issuer = os.environ["OIDC_ISSUER"]
client_id = os.environ["OIDC_CLIENT_ID"]
if not issuer.startswith("https://"):
    raise ValueError("OIDC_ISSUER must use HTTPS")
# Fixed trusted URL, never a jku/x5u supplied by an incoming JWT.
jwks = jwt.PyJWKClient(issuer.rstrip("/") + "/api/oauth2/jwks", timeout=5, lifespan=60)
store = redis.Redis.from_url(os.environ["REDIS_URL"], socket_connect_timeout=3, socket_timeout=3)
prefix = f"rp:{json.dumps([issuer, client_id])}:"

# Only publish the session cookie after register_session succeeds. All local
# sessions use the same TTL, so the index outlives every session it references.
SESSION_TTL = 86400
register = store.register_script("""
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('SET', KEYS[2], ARGV[1], 'EX', ARGV[3])
redis.call('SADD', KEYS[3], ARGV[2])
redis.call('EXPIRE', KEYS[3], ARGV[3])
return 1
""")


def register_session(sid, local_session_id, serialized_session):
    """Call in the OIDC callback with a verified sid and a new random local ID."""
    sid = str(uuid.UUID(sid))
    keys = [prefix + "revoked:" + sid, prefix + "session:" + local_session_id, prefix + "oidc:" + sid]
    return bool(register(keys=keys, args=[serialized_session, local_session_id, SESSION_TTL]))


invalidate = store.register_script("""
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
local sessions = redis.call('SMEMBERS', KEYS[2])
for _, id in ipairs(sessions) do redis.call('DEL', ARGV[1] .. 'session:' .. id) end
redis.call('DEL', KEYS[2])
redis.call('SET', KEYS[3], '1', 'EX', 172800)
redis.call('SET', KEYS[1], '1', 'EX', 172800)
return 1
""")


@app.post("/backchannel-logout")
def logout():
    token = request.form.get("logout_token", "")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("typ") != "logout+jwt" or header.get("alg") != "RS256":
            return "invalid token type", 400
        key = jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=["RS256"], audience=client_id,
            issuer=issuer, leeway=30,
            options={"strict_aud": True, "require": ["iss", "aud", "iat", "exp", "jti", "sid", "sub", "events"]},
        )
        if ("nonce" in claims or claims["events"] != {
            "http://schemas.openid.net/event/backchannel-logout": {}
        } or claims["iat"] < time.time() - 180):
            return "invalid logout claims", 400
        sid = str(uuid.UUID(claims["sid"]))
        jti = str(uuid.UUID(claims["jti"]))
        # Deletion and replay acknowledgement commit atomically. A failed store
        # write returns 503 so Pero retries; duplicates/unknown sessions return 200.
        invalidate(keys=[prefix + "logout:" + jti, prefix + "oidc:" + sid, prefix + "revoked:" + sid],
                   args=[prefix])
    except jwt.PyJWKClientConnectionError:
        return "keys unavailable", 503
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        return "invalid logout token", 400
    except redis.RedisError:
        return "session store unavailable", 503
    return "", 200
