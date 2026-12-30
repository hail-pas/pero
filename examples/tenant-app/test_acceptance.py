"""Offline issuer contract + real Redis. Never use a business Redis instance."""
import base64
import hashlib
import io
import json
import os
import runpy
import secrets
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import jwt
import requests

redis_url = os.environ["PERO_TEST_REDIS_URL"]
if urlsplit(redis_url).hostname != "127.0.0.1":
    raise RuntimeError("Dedicated loopback test Redis required")
os.environ.update(PERO_ISSUER="https://issuer.test", PERO_CLIENT_ID=str(uuid.uuid4()),
                  PERO_REDIRECT_URI="http://127.0.0.1:8092/callback",
                  PERO_CLIENT_SECRET=secrets.token_urlsafe(32), REDIS_URL=redis_url)
import app as rp

request_json = rp.request_json
fixtures = Path(__file__).resolve().parents[2] / "tests/fixtures"
private = (fixtures / "rsa-private.pem").read_bytes()
public = (fixtures / "rsa-public.pem").read_bytes()


def digest(value):
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()[:16]).rstrip(b"=").decode()


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.client = rp.app.test_client()
        self.workspace = str(uuid.uuid4())
        self.session = str(uuid.uuid4())
        self.now = int(time.time())
        self.subject = {"iss": rp.ISSUER, "aud": rp.CLIENT_ID, "sid": self.session,
                        "sub": str(uuid.uuid4()), "iat": self.now, "exp": self.now + 120}
        self.status = dict(self.subject, active=True, client_id=rp.CLIENT_ID, tenant_id=self.workspace)
        self.rotations = 0
        self.nonce = None
        self.jwks = self.enterContext(patch.object(rp, "jwks"))
        self.jwks.return_value.get_signing_key_from_jwt.return_value = SimpleNamespace(key=public)
        self.enterContext(patch.object(rp, "request_json", side_effect=self.protocol))
        self.enterContext(patch.object(rp, "discovery", return_value={
            "authorization_endpoint": rp.ISSUER + "/authorize", "token_endpoint": "token",
            "introspection_endpoint": "introspection", "end_session_endpoint": rp.ISSUER + "/end",
            "revocation_endpoint": "revoke"}))

    def protocol(self, method, url, **kwargs):
        if url.endswith("/choices"):
            return {"rows": []}
        form = kwargs["data"]
        if url == "introspection":
            return self.status
        if url == "revoke":
            return {}
        self.assertEqual(url, "token")
        if form["grant_type"] == "refresh_token":
            self.rotations += 1
            time.sleep(0.08)
            return {"access_token": "new", "refresh_token": "next", "expires_in": 300}
        self.assertEqual(self.challenge, base64.urlsafe_b64encode(
            hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode())
        claims = dict(self.subject, tenant_id=self.workspace, nonce=self.nonce, at_hash=digest("access"),
                      c_hash=digest(form["code"]))
        return {"access_token": "access", "refresh_token": "refresh",
                "id_token": jwt.encode(claims, private, algorithm="RS256", headers={"kid": "test"})}

    def sign_in(self, *, due=False):
        redirect = self.client.get("/login?tenant_id=" + self.workspace).location
        params = parse_qs(urlsplit(redirect).query)
        self.challenge, self.nonce = params["code_challenge"][0], params["nonce"][0]
        callback = "/callback?code=test&state=" + params["state"][0]
        self.assertEqual(self.client.get(callback).status_code, 302)
        self.assertEqual(self.client.get(callback).status_code, 400)
        self.local = self.client.get_cookie(rp.COOKIE).value
        self.key = rp.session_key(self.local)
        data = json.loads(rp.store.get(self.key))
        if due:
            rp.store.set(self.key, json.dumps(dict(data, refresh_at=0)), xx=True, keepttl=True)
        self.csrf = {"csrf": data["csrf"]}

    def test_rotation_is_single_use_and_preserves_absolute_expiry(self):
        self.sign_in(due=True)
        before = rp.store.pttl(self.key)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(rp.refresh, [self.local] * 4))
        self.assertEqual(self.rotations, 1)
        self.assertTrue(all(v["refresh_token"] == "next" for v in results))
        self.assertTrue(0 < rp.store.pttl(self.key) <= before)

    def test_timeout_does_not_replay_or_resurrect(self):
        self.sign_in(due=True)
        with patch.object(rp, "client_post", side_effect=requests.Timeout) as send:
            self.assertEqual(self.client.get("/").status_code, 503)
            self.assertTrue(rp.store.exists(self.key))
            settled = rp.refresh(self.local)
            self.assertNotIn("refresh_token", settled)
            self.assertNotIn("rotating", settled)
            self.assertEqual(send.call_count, 1)

    def test_online_failure_keeps_cookie_but_mismatched_tenant_ends_session(self):
        self.sign_in()
        with patch.object(rp, "client_post", side_effect=requests.ConnectionError):
            self.assertEqual(self.client.get("/").status_code, 503)
        self.assertIn(self.workspace, self.client.get("/").text)
        self.status["tenant_id"] = str(uuid.uuid4())
        self.assertNotIn(self.workspace, self.client.get("/").text)
        self.assertFalse(rp.store.exists(self.key))
        self.assertFalse(rp.store.exists(rp.PREFIX + "rp:" + self.session))

    def test_expired_or_malformed_active_response_is_not_trusted(self):
        self.sign_in()
        for exp in [None, self.now - 1, True]:
            self.status["exp"] = exp
            response = self.client.get("/")
            self.assertEqual(response.status_code, 503)
            self.assertNotIn(self.workspace, response.text)
        self.assertTrue(rp.store.exists(self.key))

    def test_callback_rejects_mixed_outcomes_and_a_different_issuer(self):
        params = parse_qs(urlsplit(self.client.get("/login").location).query)
        callback = "/callback?code=test&state=" + params["state"][0]
        for suffix in ("&error=cancelled", "&error=", "&iss=https://other.test", "&code=test"):
            self.assertEqual(self.client.get(callback + suffix).status_code, 400)
        self.assertIsNone(self.client.get_cookie(rp.COOKIE))

    def test_local_logout_blocks_a_late_step_up_with_a_different_sid(self):
        self.sign_in()
        params = parse_qs(urlsplit(self.client.post("/step-up", data=self.csrf).location).query)
        self.challenge, self.nonce = params["code_challenge"][0], params["nonce"][0]
        pending = self.client.get_cookie(rp.FLOW_COOKIE).value
        self.assertEqual(self.client.post("/local-logout", data=self.csrf).status_code, 302)
        self.assertFalse(rp.store.exists(rp.PREFIX + "rp:" + self.session))
        # Model a callback that was already in flight with both browser cookies.
        self.client.set_cookie(rp.COOKIE, self.local)
        self.client.set_cookie(rp.FLOW_COOKIE, pending)
        self.subject["sid"] = self.status["sid"] = str(uuid.uuid4())
        self.status.update(mfa_verified=True, mfa_verified_at=int(time.time()), mfa_valid_for_seconds=600)
        path = "/callback?code=test&state=" + params["state"][0]
        self.assertEqual(self.client.get(path).status_code, 403)
        self.assertFalse(list(rp.store.scan_iter(match=rp.PREFIX + "session:*")))

    def test_signed_logout_is_idempotent_and_blocks_late_local_registration(self):
        self.sign_in()
        claims = dict(self.subject, jti=str(uuid.uuid4()),
                      events={"http://schemas.openid.net/event/backchannel-logout": {}})

        def deliver(kind):
            token = jwt.encode(claims, private, algorithm="RS256", headers={"typ": kind, "kid": "test"})
            return self.client.post("/backchannel-logout", data={"logout_token": token}).status_code

        self.assertEqual(deliver("JWT"), 400)
        self.assertTrue(rp.store.exists(self.key))
        for _ in range(2):
            self.assertEqual(deliver("logout+jwt"), 200)
        self.assertFalse(rp.store.exists(self.key))
        self.assertTrue(rp.store.exists(rp.PREFIX + "revoked:" + self.session))

    def test_local_and_sso_logout_are_distinct_and_require_csrf(self):
        self.sign_in()
        self.assertEqual(self.client.post("/local-logout").status_code, 403)
        self.assertEqual(self.client.post("/local-logout", data=self.csrf).location, "/")
        self.assertFalse(rp.store.exists(self.key))
        self.sign_in()
        self.assertEqual(self.client.post("/logout", data=self.csrf).location, rp.ISSUER + "/end")
        self.assertFalse(rp.store.exists(self.key))

    def test_revocation_outage_still_signs_out_here(self):
        self.sign_in()
        original = self.local
        index = rp.PREFIX + "rp:" + self.session

        def timeout(endpoint, _form):
            self.assertEqual(endpoint, "revocation_endpoint")
            self.assertFalse(rp.store.exists(self.key, index))
            raise requests.Timeout

        with patch.object(rp, "client_post", timeout):
            response = self.client.post("/logout", data=self.csrf)
        self.assertEqual(response.status_code, 503)
        self.assertIn("Signed out here", response.text)
        self.assertIsNone(self.client.get_cookie(rp.COOKIE))
        self.assertTrue(rp.store.exists(rp.PREFIX + "signed-out:" + original))
        self.client.set_cookie(rp.COOKIE, original)
        self.assertNotIn(self.workspace, self.client.get("/").text)

    def test_logout_does_not_keep_a_session_after_the_rotation_wait_expires(self):
        self.sign_in(due=True)
        waiting = rp.store.lock(self.key + ":refresh", timeout=10, blocking_timeout=0.05)
        with rp.rotation_lock(self.key), patch.object(rp, "rotation_lock", return_value=waiting), \
                patch.object(rp, "client_post") as post:
            response = self.client.post("/logout", data=self.csrf)
            self.assertEqual(response.status_code, 503)
            self.assertIsNone(self.client.get_cookie(rp.COOKIE))
            self.assertFalse(rp.store.exists(self.key, rp.PREFIX + "rp:" + self.session))
            self.assertFalse(rp.store.set(self.key, "late rotation", xx=True, keepttl=True))
            post.assert_not_called()

    def test_issuer_connections_do_not_share_cookies_or_ambient_credentials(self):
        http = rp.issuer_http()
        http.cookies.set("session", "first-request")
        self.assertIs(rp.issuer_http(), http)
        self.assertFalse(http.cookies)
        self.assertFalse(http.trust_env)
        with ThreadPoolExecutor(max_workers=1) as pool:
            self.assertIsNot(pool.submit(rp.issuer_http).result(), http)

    def test_known_temporary_outage_retains_the_rotating_credential(self):
        self.sign_in(due=True)
        response = requests.Response()
        response.status_code = 503
        response._content = b'{"error":"temporarily_unavailable"}'
        response._content_consumed = True
        with patch.object(rp, "request_json", request_json), patch.object(requests.Session, "request", return_value=response):
            self.assertEqual(self.client.get("/").status_code, 503)
        self.assertEqual(json.loads(rp.store.get(self.key))["refresh_token"], "refresh")
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.rotations, 1)

    def test_rejected_refresh_discards_both_session_and_index(self):
        self.sign_in(due=True)
        with patch.object(rp, "client_post", side_effect=rp.PeroError(400, "invalid_grant")):
            self.assertNotIn(self.workspace, self.client.get("/").text)
        self.assertFalse(rp.store.exists(self.key, rp.PREFIX + "rp:" + self.session))

    def test_logout_during_rotation_does_not_resurrect_session(self):
        self.sign_in(due=True)

        def finish(*_args):
            rp.store.delete(self.key)
            return {"access_token": "new", "refresh_token": "next", "expires_in": 300}

        with patch.object(rp, "client_post", side_effect=finish):
            self.assertIsNone(rp.refresh(self.local))
        self.assertFalse(rp.store.exists(self.key))

    def test_sso_logout_waits_for_rotation_and_revokes_new_token(self):
        self.sign_in(due=True)
        reserved, logging_out = Event(), Event()
        revoked = []
        acquire = rp.rotation_lock
        post = rp.client_post

        def lock(key):
            if reserved.is_set():
                logging_out.set()
            return acquire(key)

        def send(endpoint, form):
            if endpoint == "token_endpoint":
                reserved.set()
                self.assertTrue(logging_out.wait(2))
            if endpoint == "revocation_endpoint":
                revoked.append(form["token"])
            return post(endpoint, form)

        with patch.object(rp, "client_post", send), patch.object(rp, "rotation_lock", lock), ThreadPoolExecutor(1) as pool:
            result = pool.submit(rp.refresh, self.local)
            self.assertTrue(reserved.wait(2))
            self.assertEqual(self.client.post("/logout", data=self.csrf).status_code, 302)
            self.assertEqual(result.result()["refresh_token"], "next")
        self.assertEqual(revoked, ["next"])
        self.assertFalse(rp.store.exists(self.key))

    def test_step_up_rechecks_subject_and_freshness(self):
        self.sign_in()

        def verify():
            location = self.client.post("/step-up", data=self.csrf).location
            params = parse_qs(urlsplit(location).query)
            self.assertEqual(params["prompt"], ["mfa"])
            self.assertEqual(params["tenant_id"], [self.workspace])
            self.challenge, self.nonce = params["code_challenge"][0], params["nonce"][0]
            return "/callback?code=new&state=" + params["state"][0]

        self.assertEqual(self.client.get(verify()).status_code, 403)
        self.status.update(mfa_verified=True, mfa_verified_at=self.now - 10, mfa_valid_for_seconds=600)
        self.assertEqual(self.client.get(verify()).status_code, 403)
        path = verify()
        self.status["mfa_verified_at"] = int(time.time())
        original = self.subject["sub"]
        self.subject["sub"] = self.status["sub"] = str(uuid.uuid4())
        self.assertEqual(self.client.get(path).status_code, 403)
        self.subject["sub"] = self.status["sub"] = original
        path = verify()
        self.subject["sid"] = self.status["sid"] = str(uuid.uuid4())
        self.status["mfa_verified_at"] = int(time.time())
        self.assertEqual(self.client.get(path).status_code, 302)
        self.assertFalse(rp.store.exists(self.key, rp.PREFIX + "rp:" + self.session))
        self.assertEqual(rp.store.get(rp.PREFIX + "rp:" + self.subject["sid"]),
                         self.client.get_cookie(rp.COOKIE).value)

    def test_sync_matches_both_workspace_and_account_before_acknowledging(self):
        event = dict(self.subject, jti=str(uuid.uuid4()), event="tenant.membership.changed",
                     tenant_id=self.workspace, occurred_at=self.now)
        key = rp.PREFIX + "membership:" + self.workspace + ":" + event["sub"]
        seen = rp.PREFIX + "seen:" + event["jti"]

        def send(kind="pero-account-sync+jwt"):
            value = jwt.encode(event, private, algorithm="RS256", headers={"typ": kind, "kid": "test"})
            return self.client.post("/account-sync", data={"event_token": value}).status_code

        with patch.object(rp, "snapshot", return_value={"tenant_id": str(uuid.uuid4())}):
            self.assertEqual(send("logout+jwt"), 400)
            self.assertEqual(send(), 503)
        with patch.object(rp, "snapshot", side_effect=lambda path, params: dict(params, active="false")):
            self.assertEqual(send(), 503)
        self.assertFalse(rp.store.exists(seen, key))
        with patch.object(rp, "snapshot", side_effect=lambda path, params: dict(params, active=False)) as read:
            self.assertEqual(send(), 200)
            self.assertEqual(send(), 200)
            self.assertEqual(read.call_count, 2)
        self.assertFalse(json.loads(rp.store.get(key))["active"])
        for projection in (key, rp.PREFIX + "tenant:" + self.workspace):
            self.assertTrue(0 < rp.store.ttl(projection) <= rp.PROJECTION_TTL)

    def test_reconciliation_replaces_stale_profile_and_limits_retention(self):
        sub = self.subject["sub"]
        key = rp.PREFIX + "account:" + sub
        rp.store.set(key, json.dumps({"profile": {"email": "old@example.test"}}))
        with patch.object(rp, "snapshot", side_effect=[
                {"rows": [{"sub": sub, "profile": {"email": "redact@example.test"}, "active": False}], "next": None},
                {"rows": [], "next": None}, {"rows": [], "next": None}]):
            rp.reconcile()
        self.assertEqual(json.loads(rp.store.get(key))["profile"], {})
        for name in (key, rp.REVISION):
            self.assertTrue(0 < rp.store.ttl(name) <= rp.PROJECTION_TTL)

    def test_account_only_receiver_expires_snapshots_and_skips_duplicate_writes(self):
        with patch.dict(os.environ, OIDC_ISSUER=rp.ISSUER, OIDC_CLIENT_ID=rp.CLIENT_ID,
                        OIDC_CLIENT_SECRET=rp.CLIENT_SECRET):
            receiver = runpy.run_path(str(Path(__file__).resolve().parents[1] / "account-sync/app.py"))
        event = dict(self.subject, jti=str(uuid.uuid4()), event="account.status_changed", occurred_at=self.now)
        token = jwt.encode(event, private, algorithm="RS256",
                           headers={"typ": "pero-account-sync+jwt", "kid": "test"})
        account = receiver["prefix"] + "account:" + event["sub"]
        seen = receiver["prefix"] + "sync-event:" + event["jti"]
        self.addCleanup(rp.store.delete, account, seen)
        client = receiver["app"].test_client()
        snapshot = {"sub": event["sub"], "active": False, "profile": {"name": "Old"}}
        with patch.object(receiver["jwks"], "get_signing_key_from_jwt", return_value=SimpleNamespace(key=public)), \
                patch.object(receiver["http"], "open", return_value=io.BytesIO(json.dumps(snapshot).encode())) as read:
            self.assertEqual(client.post("/account-sync", data={"event_token": token}).status_code, 200)
            self.assertEqual(json.loads(rp.store.get(account))["profile"], {})
            self.assertTrue(0 < rp.store.ttl(account) <= receiver["PROJECTION_TTL"])
            rp.store.expire(account, 60)
            self.assertEqual(client.post("/account-sync", data={"event_token": token}).status_code, 200)
            self.assertTrue(0 < rp.store.ttl(account) <= 60)
            read.assert_called_once()

    def tearDown(self):
        for key in rp.store.scan_iter(match=rp.PREFIX + "*"):
            rp.store.delete(key)


if __name__ == "__main__":
    unittest.main()
