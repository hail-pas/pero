"""Exercise the Flask routes against the isolated Rust release fixture."""
import json
import sys
from urllib.parse import urlsplit

import app as rp


def main():
    if not all(urlsplit(value).hostname == "127.0.0.1" for value in
               (rp.ISSUER, rp.REDIRECT_URI, rp.REDIS_URL)):
        raise ValueError("Only the loopback fixture is supported")
    client = rp.app.test_client()
    # The parent browser owns the Pero session. Only the authorization URL
    # and the exact callback cross this private pipe, never an access token.
    def authorize(response):
        print(response.location, flush=True)
        callback = sys.stdin.readline().strip()
        assert callback.startswith(rp.REDIRECT_URI + "?")
        assert client.get("/callback?" + urlsplit(callback).query).status_code == 302
        local = client.get_cookie(rp.COOKIE)
        assert local.http_only and local.same_site == "Lax"
        return rp.session_key(local.value)

    key = authorize(client.get("/login"))
    before = json.loads(rp.store.get(key))
    # Advance only the test RP's local refresh threshold.
    rp.store.set(key, json.dumps(dict(before, refresh_at=0)), xx=True, keepttl=True)
    home = client.get("/")
    assert home.status_code == 200 and before["tenant_id"] in home.text
    after = json.loads(rp.store.get(key))
    assert before["refresh_token"] != after["refresh_token"]
    assert before["sid"] == after["sid"]
    fresh_key = authorize(client.post("/step-up", data={"csrf": after["csrf"]}))
    fresh = json.loads(rp.store.get(fresh_key))
    assert fresh["sid"] != after["sid"] and fresh["sub"] == after["sub"]
    assert fresh["tenant_id"] == after["tenant_id"] and rp.introspect(fresh)["mfa_verified"]
    assert not rp.store.exists(key)
    assert rp.introspect(after) is None
    assert client.post("/logout", data={"csrf": fresh["csrf"]}).status_code == 302
    assert not rp.store.exists(fresh_key)
    assert rp.introspect(fresh) is None


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        # Report a fixed source line only. Exception messages can contain credentials.
        import traceback
        frames = traceback.extract_tb(failure.__traceback__)
        sys.exit(next((f.lineno for f in reversed(frames) if f.filename == __file__), 1))
