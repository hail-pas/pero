import time

from pero import SERVICE, main, require


def run(client, scope):
    requested = set(scope.split(' '))
    require(requested <= set(client.scopes), 'invalid_scope')
    config = client.config
    issued = client.post('token', grant_type=SERVICE, scope=scope)
    access = issued['access_token']
    require(isinstance(access, str) and access)
    try:
        require(issued['token_type'] == 'Bearer' and type(issued['expires_in']) is int
                and issued['expires_in'] == config['expires_in']
                and set(issued['scope'].split(' ')) == requested
                and 'refresh_token' not in issued and 'id_token' not in issued, 'invalid_service_token')
        claims = client.post('introspect', token=access)
        require(claims.get('active') is True and claims.get('principal_type') == 'service'
                and claims.get('token_type') == 'Bearer'
                and type(claims.get('iat')) is int and type(claims.get('exp')) is int
                and claims.get('iss') == client.issuer and claims.get('client_id') == client.identifier
                and claims.get('sub') == config['subject'] and claims.get('aud') == config['audience']
                and set(claims['scope'].split(' ')) == requested
                and claims['iat'] <= time.time() < claims['exp']
                and claims['exp'] - claims['iat'] == config['expires_in']
                and 'sid' not in claims and 'tenant_id' not in claims, 'invalid_service_identity')
    finally:
        client.post('revoke', token=access)
    require(client.post('introspect', token=access).get('active') is False, 'revocation_not_confirmed')
    print('service: active, revoked, inactive')


if __name__ == '__main__':
    main(SERVICE, run)
