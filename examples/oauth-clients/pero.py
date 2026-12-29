"""One synchronous flow per invocation. Trust the reviewed config, never remote URLs."""
import argparse
import base64
import http.client
import json
import os
import re
import signal
import time
import sys
from urllib.parse import quote_plus, urlencode, urlsplit
from uuid import UUID

DEVICE = 'urn:ietf:params:oauth:grant-type:device_code'
SERVICE = 'client_credentials'
HTTP_TIMEOUT = 5


class Failure(Exception):
    """Only fixed diagnostics, never server text."""


def require(condition, reason='invalid_response'):
    if not condition:
        raise Failure(reason)


def trusted(url):
    require(isinstance(url, str) and url.isascii() and all(32 < ord(c) < 127 for c in url)
            and not any(c in url for c in '@?#\\'), 'invalid_url')
    try:
        parts = urlsplit(url)
        require(parts.port != 0 and re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[^\[\]:%]+)(?::[0-9]+)?',
                                                parts.netloc), 'invalid_url')
    except ValueError as err:
        raise Failure('invalid_url') from err
    require(parts.hostname and (parts.scheme == 'https' or (parts.scheme == 'http' and
            parts.hostname in {'localhost', '127.0.0.1', '::1'})), 'invalid_url')
    return parts


def _timeout(signum, frame):
    raise TimeoutError('request deadline exceeded')


def request(url, fields=None, headers=None, deadline=None):
    # This single-threaded CLI owns the process timer. Socket timeouts alone
    # allow a slow response to keep the request alive indefinitely.
    if signal.getitimer(signal.ITIMER_REAL)[0]:
        raise Failure('request_timer_busy')
    previous = signal.signal(signal.SIGALRM, _timeout)
    try:
        budget = HTTP_TIMEOUT if deadline is None else min(HTTP_TIMEOUT, deadline - time.monotonic())
        require(budget > 0, 'expired_token')
        signal.setitimer(signal.ITIMER_REAL, budget)
        return _request(url, fields, headers)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _request(url, fields, headers):
    # No redirects, ambient proxy configuration, cookies, automatic retries or netrc.
    parts = trusted(url)
    connection = http.client.HTTPSConnection if parts.scheme == 'https' else http.client.HTTPConnection
    conn = connection(parts.hostname, parts.port, timeout=HTTP_TIMEOUT)
    try:
        if fields is None:
            conn.request('GET', parts.path)
        else:
            conn.request('POST', parts.path, urlencode(fields),
                         {'Content-Type': 'application/x-www-form-urlencoded', **(headers or {})})
        with conn.getresponse() as response:
            if response.status >= 500:
                raise Failure('temporarily_unavailable')
            if response.status == 401:
                raise Failure('invalid_client')
            require(response.status in (200, 400), 'unexpected_http_status')
            body = response.read(65537)
            require(len(body) <= 65536)
            data = json.loads(body, object_pairs_hook=unique_fields) if body else {}
            require(isinstance(data, dict))
            if response.status == 400:
                error = data.get('error')
                if error in ('authorization_pending', 'slow_down', 'access_denied', 'invalid_grant',
                             'invalid_client', 'invalid_scope', 'unauthorized_client', 'expired_token'):
                    raise Failure(error)
                raise Failure('request_rejected')
            require('error' not in data)
            return data
    finally:
        conn.close()


class Client:
    def __init__(self, config, grant):
        self.config = config
        self.issuer = config['issuer']
        trusted(self.issuer)
        self.base = self.issuer.rstrip('/')
        self.identifier = config['client_id']
        self.auth = config['token_endpoint_auth_method']
        self.scopes = config['scope'].split(' ')
        grants = config['grant_types']
        require(isinstance(grants, list) and grant in grants and len(set(grants)) == len(grants)
                and 'client_secret' not in config
                and isinstance(self.identifier, str) and self.identifier, 'invalid_config')
        self.paths = {'token': 'token_endpoint', 'revoke': 'revocation_endpoint'}
        if grant == SERVICE:
            require(grants == [SERVICE] and self.auth == 'client_secret_basic' and
                    type(config['expires_in']) is int and 60 <= config['expires_in'] <= 900, 'invalid_service')
            for field, prefix in [('audience', 'urn:pero:app:'), ('subject', 'service:')]:
                value = config[field]
                require(value.startswith(prefix) and str(UUID(value[len(prefix):])) == value[len(prefix):], 'invalid_service')
            require(all(re.fullmatch(r'svc(?:\.[a-z0-9_-]+)+', s) for s in self.scopes), 'invalid_scope')
            self.paths['introspect'] = 'introspection_endpoint'
        else:
            # SSO may be hosted separately. The operator pins its exact URL
            # independently; never use an unverified URL from the device response.
            require(set(grants) <= {DEVICE, 'authorization_code', 'refresh_token'} and
                    self.auth in ('none', 'client_secret_basic'), 'invalid_device')
            require(all(re.fullmatch(r'[!#-\[\]-~]+', s) and not s.startswith('svc.') for s in self.scopes), 'invalid_scope')
            require(trusted(config['verification_uri']).path.endswith('/device'), 'invalid_url')
            require(self.auth != 'none' or not os.environ.get('PERO_CLIENT_SECRET'), 'public_client_must_not_have_secret')
            self.paths['device_authorization'] = 'device_authorization_endpoint'

    def discover(self):
        url = self.base + '/.well-known/openid-configuration'
        require(self.config.get('discovery_url', url) == url, 'untrusted_discovery')
        doc = request(url)
        require(doc.get('issuer') == self.issuer and isinstance(doc.get('grant_types_supported'), list)
                and set(self.config['grant_types']) <= set(doc['grant_types_supported']), 'untrusted_discovery')
        for path, key in self.paths.items():
            expected = self.base + '/api/oauth2/' + path
            require(doc.get(key) == expected == self.config.get(key, expected), 'untrusted_endpoint')
            if path != 'device_authorization':
                methods = doc.get(key + '_auth_methods_supported')
                require(isinstance(methods, list) and self.auth in methods, 'untrusted_discovery')

    def post(self, path, *, deadline=None, **fields):
        headers = {}
        secret = os.environ.get('PERO_CLIENT_SECRET')
        if self.auth == 'none':
            require(not secret, 'public_client_must_not_have_secret')
            fields['client_id'] = self.identifier
        else:
            require(secret, 'missing_server_secret')
            raw = quote_plus(self.identifier) + ':' + quote_plus(secret)
            headers['Authorization'] = 'Basic ' + base64.b64encode(raw.encode()).decode()
        return request(self.base + '/api/oauth2/' + path, fields, headers, deadline)


def unique_fields(pairs):
    # Never let a later member replace an issuer, endpoint or active flag.
    fields = dict(pairs)
    require(len(fields) == len(pairs), 'invalid_config_or_response')
    return fields


def main(grant, run):
    parser = argparse.ArgumentParser()
    parser.add_argument('config', help='reviewed wizard JSON file or - for stdin')
    parser.add_argument('--check', action='store_true', help='validate configuration and Discovery only')
    parser.add_argument('--scope', help='requested scope subset (default: first configured scope)')
    args = parser.parse_args()
    try:
        if args.config == '-':
            config = json.load(sys.stdin, object_pairs_hook=unique_fields)
        else:
            with open(args.config, encoding='utf-8') as stream:
                config = json.load(stream, object_pairs_hook=unique_fields)
        client = Client(config, grant)
        scope = client.scopes[0] if args.scope is None else args.scope
        require(set(scope.split(' ')) <= set(client.scopes), 'invalid_scope')
        client.discover()
        if args.check:
            print('configuration and discovery verified')
        else:
            run(client, scope)
    except Failure as err:
        sys.exit(str(err))
    except (OSError, http.client.HTTPException):
        sys.exit('network_error: outcome unknown; check the isolated client before restarting')
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        sys.exit('invalid_config_or_response')
    except KeyboardInterrupt:
        sys.exit('cancelled')
