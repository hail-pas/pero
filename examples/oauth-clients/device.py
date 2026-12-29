import re
import time

from pero import DEVICE, Failure, main, require


def poll(client, code, interval, deadline):
    while time.monotonic() + interval < deadline:
        time.sleep(interval)
        if time.monotonic() >= deadline:
            break
        try:
            return client.post('token', deadline=deadline, grant_type=DEVICE, device_code=code)
        except Failure as err:
            if str(err) == 'slow_down':
                interval += 5
            elif str(err) != 'authorization_pending':
                raise
    raise Failure('expired_token')


def validate_token(token, scope, refresh):
    require(isinstance(token.get('access_token'), str) and token['access_token']
            and type(token.get('expires_in')) is int and token['expires_in'] > 0
            and token.get('token_type') == 'Bearer' and isinstance(token.get('scope'), str)
            and set(token['scope'].split(' ')) == set(scope.split(' ')))
    if refresh:
        require(isinstance(token.get('refresh_token'), str) and token['refresh_token'], 'unexpected_refresh_policy')
    else:
        require('refresh_token' not in token, 'unexpected_refresh_policy')


def run(client, scope):
    started = time.monotonic()
    device = client.post('device_authorization', scope=scope)
    interval = device.get('interval', 5)
    lifetime = device['expires_in']
    require(type(interval) is int and 1 <= interval <= 600 and type(lifetime) is int and 0 < lifetime <= 600)
    require(device['verification_uri'] == client.config['verification_uri'], 'untrusted_verification_uri')
    require(re.fullmatch('[A-Z]{4}-[A-Z]{4}', device['user_code']))
    require(isinstance(device['device_code'], str) and device['device_code'])
    print(device['verification_uri'], device['user_code'], flush=True)
    token = poll(client, device['device_code'], interval, started + lifetime)
    refresh = 'refresh_token' in client.config['grant_types']
    revoke = token['access_token']
    require(isinstance(revoke, str) and revoke)
    try:
        validate_token(token, scope, refresh)
        if refresh:
            # Access may expire before cleanup. Pero also accepts the prior refresh
            # token after rotation if the response never reaches this process.
            revoke = token['refresh_token']
            rotated = client.post('token', grant_type='refresh_token', refresh_token=revoke)
            validate_token(rotated, scope, True)
            require(rotated['refresh_token'] != token['refresh_token'])
            revoke = rotated['refresh_token']
    finally:
        client.post('revoke', token=revoke)
    print('device: refreshed, revoked' if refresh else 'device: revoked')


if __name__ == '__main__':
    main(DEVICE, run)
