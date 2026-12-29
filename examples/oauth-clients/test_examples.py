import io
import json
import os
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import device
import service
from pero import Client, Failure, DEVICE

ISSUER = 'https://id.example.org'
SERVICE = dict(issuer=ISSUER, client_id='jobs', scope='svc.jobs.read svc.jobs.write',
               grant_types=['client_credentials'], token_endpoint_auth_method='client_secret_basic',
               subject='service:00000000-0000-0000-0000-000000000001', expires_in=300,
               audience='urn:pero:app:00000000-0000-0000-0000-000000000002')
PUBLIC = dict(issuer=ISSUER, client_id='tv', scope='openid', grant_types=[DEVICE],
              verification_uri=ISSUER + '/device', token_endpoint_auth_method='none')


class Examples(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, PERO_CLIENT_SECRET='')
        env.start()
        self.addCleanup(env.stop)

    def test_device_waits_and_stops(self):
        for terminal in ['access_denied', 'expired_token', 'invalid_grant', 'temporarily_unavailable']:
            waits = []
            with patch('device.time.sleep', waits.append), patch('pero.Client.post', side_effect=[
                Failure('authorization_pending'), Failure('slow_down'), Failure('slow_down'),
                Failure('authorization_pending'), Failure(terminal),
            ]) as post, self.assertRaisesRegex(Failure, terminal):
                device.poll(Client(PUBLIC, DEVICE), 'opaque', 3, time.monotonic() + 120)
            self.assertEqual(waits, [3, 3, 8, 13, 13])
            self.assertEqual(post.call_count, 5)

    def test_invalid_token_lifetimes_and_rotation(self):
        token = dict(token_type='Bearer', scope='openid', expires_in=90, access_token='opaque', refresh_token='next')
        for bad in [dict(expires_in=0), dict(expires_in=True), dict(token_type='Basic'),
                    dict(access_token=1), dict(refresh_token=1), dict(scope='profile')]:
            with self.assertRaises(Failure):
                device.validate_token(token | bad, 'openid', True)

    def test_deadline_and_timeout_do_not_reissue(self):
        client = Client(PUBLIC, DEVICE)
        with patch('pero.Client.post', side_effect=TimeoutError) as post, patch('device.time.sleep'):
            with self.assertRaisesRegex(Failure, 'expired_token'):
                device.poll(client, 'opaque', 5, time.monotonic() + 1)
            post.assert_not_called()
            with self.assertRaises(TimeoutError):
                device.poll(client, 'opaque', 5, time.monotonic() + 60)
            self.assertEqual(post.call_count, 1)

    def test_no_device_secret_or_untrusted_endpoint(self):
        for bad in [dict(client_secret='hidden'), dict(issuer='http://remote.test'),
                    dict(issuer='https://id.example.org@evil.test'), dict(scope='svc.jobs.read'),
                    dict(verification_uri='https://id.test:not-a-port/device'),
                    dict(verification_uri='https://id.test:0/device'),
                    dict(issuer='https://[::1]other.example.org'),
                    dict(grant_types=[DEVICE, DEVICE]),
                    dict(grant_types=['client_credentials']), dict(verification_uri='javascript:alert(1)')]:
            with self.assertRaises(Failure):
                Client(PUBLIC | bad, DEVICE)
        client = Client(PUBLIC, DEVICE)
        doc = dict(issuer=ISSUER, grant_types_supported=[DEVICE],
                   token_endpoint_auth_methods_supported=['none'],
                   revocation_endpoint_auth_methods_supported=['none'],
                   device_authorization_endpoint=ISSUER + '/api/oauth2/device_authorization',
                   token_endpoint=ISSUER + '/api/oauth2/token', revocation_endpoint=ISSUER + '/api/oauth2/revoke')
        with patch('pero.request', return_value=doc):
            client.discover()
        with patch('pero.request', return_value=doc | {'revocation_endpoint_auth_methods_supported': ['client_secret_basic']}), self.assertRaises(Failure):
            client.discover()
        with patch.dict(os.environ, PERO_CLIENT_SECRET='not-public'), self.assertRaises(Failure):
            Client(PUBLIC, DEVICE)
        with patch('pero.request', return_value=doc | {'grant_types_supported': DEVICE}), self.assertRaises(Failure):
            client.discover()
        for field in ['issuer', 'device_authorization_endpoint', 'token_endpoint', 'revocation_endpoint']:
            with patch('pero.request', return_value=doc | {field: 'https://other.example.org'}), self.assertRaises(Failure):
                client.discover()

    def test_ambiguous_import_is_rejected_before_discovery(self):
        from pero import main
        config = json.dumps(PUBLIC)[:-1] + ', "issuer": "https://other.example.org"}'
        with (
            patch('sys.argv', ['device.py', '-', '--check']),
            patch('sys.stdin', io.StringIO(config)),
            patch('pero.request') as request,
            self.assertRaisesRegex(SystemExit, 'invalid_config'),
        ):
            main(DEVICE, device.run)
        request.assert_not_called()

    def test_machine_discovery_requires_self_check_and_cleanup_auth(self):
        client = Client(SERVICE, 'client_credentials')
        doc = dict(issuer=ISSUER, grant_types_supported=['client_credentials'],
                   token_endpoint_auth_methods_supported=['client_secret_basic'],
                   introspection_endpoint_auth_methods_supported=['client_secret_basic'],
                   revocation_endpoint_auth_methods_supported=['client_secret_basic'],
                   token_endpoint=ISSUER + '/api/oauth2/token',
                   introspection_endpoint=ISSUER + '/api/oauth2/introspect',
                   revocation_endpoint=ISSUER + '/api/oauth2/revoke')
        with patch('pero.request', return_value=doc):
            client.discover()
        for endpoint in ['introspection', 'revocation']:
            bad = doc | {endpoint + '_endpoint_auth_methods_supported': ['none']}
            with patch('pero.request', return_value=bad), self.assertRaisesRegex(Failure, 'untrusted_discovery'):
                client.discover()

    def test_ambiguous_introspection_is_rejected(self):
        from pero import request
        with patch('pero.http.client.HTTPSConnection') as conn:
            response = conn.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"active":false,"active":true}'
            with self.assertRaisesRegex(Failure, 'invalid_config_or_response'):
                request(ISSUER + '/api/oauth2/introspect', {'token': 'opaque'})

    def test_device_revokes_refresh_grant_even_if_rotation_times_out(self):
        client = Client(PUBLIC | {'grant_types': [DEVICE, 'refresh_token']}, DEVICE)
        start = dict(verification_uri=PUBLIC['verification_uri'], user_code='BCDF-GHJK',
                     device_code='opaque', interval=1, expires_in=600)
        token = dict(token_type='Bearer', scope='openid', expires_in=1,
                     access_token='short', refresh_token='original')
        with patch('device.time.sleep'), redirect_stdout(io.StringIO()) as out:
            with patch.object(client, 'post', side_effect=[start, token, TimeoutError, {}]) as post:
                with self.assertRaises(TimeoutError):
                    device.run(client, 'openid')
                post.assert_called_with('revoke', token='original')
            rotated = token | {'refresh_token': 'rotated'}
            with patch.object(client, 'post', side_effect=[start, token, rotated, {}]) as post:
                device.run(client, 'openid')
                post.assert_called_with('revoke', token='rotated')
        for value in ['opaque', 'short', 'original', 'rotated']:
            self.assertNotIn(value, out.getvalue())

    def test_machine_minimum_scope_and_revocation(self):
        now = int(time.time())
        scope = 'svc.jobs.read'
        token = dict(access_token='private', token_type='Bearer', scope=scope, expires_in=300)
        claims = dict(active=True, token_type='Bearer', principal_type='service', sub=SERVICE['subject'], client_id='jobs',
                      iss=ISSUER, aud=SERVICE['audience'], iat=now, exp=now + 300, scope=scope)
        client = Client(SERVICE, 'client_credentials')
        with patch.object(client, 'post', side_effect=[token, claims, {}, {'active': False}]) as post, redirect_stdout(io.StringIO()) as out:
            service.run(client, scope)
        self.assertNotIn('private', out.getvalue())
        self.assertEqual(post.call_args_list[0].kwargs['scope'], scope)
        self.assertEqual([x.args[0] for x in post.call_args_list], ['token', 'introspect', 'revoke', 'introspect'])
        for bad in [dict(aud='wrong'), dict(scope='svc.jobs.write'), dict(exp=now-1, iat=now-301),
                    dict(sub='user'), dict(principal_type='user'), dict(active=False),
                    dict(token_type='Basic'), dict(iat=float(now), exp=float(now + 300))]:
            with patch.object(client, 'post', side_effect=[token, claims | bad, {}]) as post, self.assertRaises(Failure):
                service.run(client, scope)
            self.assertEqual(post.call_args.args[0], 'revoke')
        with patch.object(client, 'post', side_effect=Failure('temporarily_unavailable')) as post:
            with self.assertRaisesRegex(Failure, 'invalid_scope'):
                service.run(client, 'svc.other')
            post.assert_not_called()
            with self.assertRaisesRegex(Failure, 'temporarily_unavailable'):
                service.run(client, scope)
            self.assertEqual(post.call_count, 1)

    def test_slow_stream_cannot_extend_request_deadline(self):
        import signal
        from pero import request
        previous = signal.getsignal(signal.SIGALRM)
        with patch('pero.HTTP_TIMEOUT', 0.05), patch('pero.http.client.HTTPSConnection') as conn:
            response = conn.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            # Keep delivering data faster than a per-read timeout, but exceed the total budget.
            def trickle(limit):
                for _ in range(50):
                    time.sleep(0.01)
                return b'{}'
            response.read.side_effect = trickle
            with self.assertRaises(TimeoutError):
                request(ISSUER + '/api/oauth2/token', {})
            conn.return_value.close.assert_called_once()
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    def test_http_errors_never_follow_or_echo(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.server.calls += 1
                self.send_response(int(self.path[1:]))
                self.send_header('Location', '/200')
                self.end_headers()
                self.wfile.write(json.dumps({'error': 'sensitive'}).encode())

            def log_message(self, *args):
                pass

        from pero import request
        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            server.calls = 0
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                for status in (307, 503):
                    with self.assertRaises(Failure) as err:
                        request(f'http://127.0.0.1:{server.server_port}/{status}', {})
                    self.assertNotIn('sensitive', str(err.exception))
                self.assertEqual(server.calls, 2)
            finally:
                server.shutdown()
                thread.join()
