"""Run via verified SSH on the Compose host. Never echo Docker, HTTP or config data."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

START = time.monotonic()
LOCK = Path('.pero-lock')
STORE = Path('.pero-release')
JOURNAL = STORE / 'state.json'
SERVICE = 'pero-user-center'
ID = r'sha256:[0-9a-f]{64}'


def phase(message):
    print(f'{time.monotonic() - START:.2f}s {message}', flush=True)


def require(condition):
    if not condition:
        raise ValueError


def run(*args, timeout=15):
    # Keep the operation serialized if SSH disconnects while a Docker command is alive.
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=timeout, text=True,
                          pass_fds=(lock.fileno(),)).stdout.strip()


def atomic(path, content):
    temp = STORE / 'write.tmp'
    with temp.open('w') as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def config_digest():
    files = [Path('config/default.toml'), Path('config/production.toml')]
    require(all(p.is_file() and not p.is_symlink() for p in files))
    return [hashlib.sha256(p.read_bytes()).hexdigest() for p in files]


def backup_reference():
    ref = Path('.pero-backup-ref')
    require(ref.is_file() and not ref.is_symlink() and not ref.stat().st_mode & 0o077)
    value = ref.read_text().strip()
    require(re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', value))
    return value


def tag(snapshot):
    require(re.fullmatch(r'PERO_IMAGE_TAG=git-[0-9a-f]{12,40}\n', snapshot['env']))
    return SERVICE + ':' + snapshot['env'].strip().split('=')[1]


def inspect_image(name):
    image, platform = run('docker', 'image', 'inspect', '--format',
                          '{{.Id}} {{.Os}}/{{.Architecture}}', name).split()
    require(platform == 'linux/amd64' and re.fullmatch(ID, image))
    return image


def container():
    found = run('docker', 'ps', '-a', '--filter', 'name=^/pero-user-center$', '--format', '{{.Names}}')
    if not found:
        return None, 'absent', None
    require(found == SERVICE)
    image, status, health = run('docker', 'inspect', '--type', 'container', '--format',
                               '{{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}', SERVICE).split()
    require(re.fullmatch(ID, image) and status in {'running', 'restarting', 'created', 'exited'})
    return image, status, health


def pin(image):
    return 'pero-release:' + image.split(':')[1]


def retain(state, container_image=None):
    keep = {pin(state[key]['image']) for key in ('previous', 'current', 'pending') if state.get(key)}
    # An interrupted forward fix may still have the superseded candidate in use.
    if container_image:
        keep.add(pin(container_image))
    refs = run('docker', 'image', 'ls', '--format', '{{.Repository}}:{{.Tag}}', 'pero-release')
    for ref in refs.splitlines():
        if re.fullmatch(r'pero-release:[a-f0-9]{64}', ref) and ref not in keep:
            run('docker', 'image', 'rm', ref)


def receive(candidate, current):
    archive = STORE / 'incoming.gz'
    digest = hashlib.sha256()
    try:
        with archive.open('wb') as stream:
            while block := sys.stdin.buffer.read(1024 * 1024):
                digest.update(block)
                stream.write(block)
        require(digest.hexdigest() == candidate.pop('sha256'))
        name = tag(candidate)
        try:
            if not JOURNAL.exists():
                # Record the installed image before loading an archive can move its tag.
                atomic(JOURNAL, json.dumps({'current': current}))
            loaded = run('docker', 'image', 'load', '-i', archive, timeout=120)
            require([line for line in loaded.splitlines() if line.startswith('Loaded image')] == ['Loaded image: ' + name])
            image = inspect_image(name)
            run('docker', 'tag', image, pin(image))
            return image
        finally:
            # Rebuilding a revision can move its tag, even on a failed preflight.
            if name == tag(current):
                run('docker', 'tag', current['image'], name)
    finally:
        archive.unlink(missing_ok=True)


def compose(env, file, *args, timeout=15):
    return run('docker', 'compose', '--project-directory', Path.cwd(), '--env-file', env,
               '-f', file, *args, timeout=timeout)


def history(image):
    require(re.fullmatch(ID, image) and inspect_image(image) == image)
    evidence = json.loads(run(
        'docker', 'run', '--rm', '--pull=never', '--network=host', '--read-only',
        '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '-e', 'PERO_RUN_MODE=production',
        '-e', 'DATABASE_URL=',
        '-v', str(Path.cwd() / 'config') + ':/opt/pero/config:ro',
        '--entrypoint', '/opt/pero/prd/migrate', image, '--release-check', timeout=20))
    compiled, applied = evidence['compiled'], evidence['applied']
    require(applied and compiled[:len(applied)] == applied)
    for name, checksum in compiled:
        require(re.fullmatch(r'[0-9]{3}_[A-Za-z0-9_]+[.]sql', name) and re.fullmatch(r'[0-9a-f]{64}', checksum))
    key = evidence['jwk']
    require(evidence['issuer'] and key['kid'] and key['kid'] == evidence['kid'] and key['alg'] == 'RS256'
            and key['use'] == 'sig' and key['kty'] == 'RSA' and key['n'] and key['e'])
    return evidence


def gate(target, exact):
    # Only a verified release has an observed preflight and a compiled manifest.
    before, compiled = target.get('before'), target.get('migrations')
    require(target['config'] == config_digest() and before and compiled and compiled[:len(before)] == before)
    evidence = history(target['image'])
    require(compiled == evidence['compiled'])
    if exact:
        require(evidence['compiled'] == evidence['applied'])
    else:
        require(evidence['applied'] in (before, compiled))
        if evidence['applied'] != compiled:
            require(target['backup'] == backup_reference())
    return evidence['issuer'], evidence['jwk']


def fetch(path, accept='application/json'):
    response = run('curl', '-q', '--silent', '--fail', '--noproxy', '*', '--max-time', '3',
                   '--max-filesize', '4194304', '--write-out', '\n%{content_type}\n%{http_code}',
                   '-H', 'Accept: ' + accept, 'http://127.0.0.1:8080' + path, timeout=4)
    body, content_type, status = response.rsplit('\n', 2)
    require(status == '200')
    mime = content_type.partition(';')[0].strip().lower()
    if path.endswith('.js'):
        require(mime in ('application/javascript', 'text/javascript'))
    else:
        require(mime == accept)
    return body.strip()


def probes(issuer, jwk):
    for delay in (0, 1, 2):
        time.sleep(delay)
        try:
            phase('readiness')
            ready = json.loads(fetch('/ready'))['data']
            require(ready['status'] == 'ok' and ready['dependencies'] == {'database': True, 'redis': True})
            phase('OIDC discovery')
            doc = json.loads(fetch('/.well-known/openid-configuration'))
            require(doc['issuer'] == issuer)
            for key, path in [('authorization_endpoint', '/oauth2/authorize'),
                              ('token_endpoint', '/api/oauth2/token'), ('jwks_uri', '/api/oauth2/jwks')]:
                require(doc[key] == issuer.rstrip('/') + path)
            phase('JWKS')
            keys = json.loads(fetch('/api/oauth2/jwks'))['keys']
            require([k for k in keys if k['kid'] == jwk['kid']] == [jwk])
            phase('login page and entry module')
            login = json.loads(fetch('/sso/login'))
            require(login['view'] == 'LoginView' and login['data']['csrf_token'])
            html = fetch('/sso/login', 'text/html')
            module = re.search(r'<script [^>]*type="module"[^>]*src="(/static/assets/[a-zA-Z0-9_.-]+[.]js)"', html)
            require('id="root"' in html and module)
            script = fetch(module[1], '*/*')
            require(script and not script.startswith('<'))
            return
        except (ValueError, KeyError, TypeError, subprocess.SubprocessError):
            if delay == 2:
                raise


def files_match(snapshot):
    return all(Path(path).is_file() and Path(path).read_text() == snapshot[key]
               for path, key in [('compose.yaml', 'compose'), ('.env', 'env')])


def accept(target):
    expected = (target['image'], 'running', 'healthy')
    require(container() == expected and files_match(target) and inspect_image(tag(target)) == target['image'])
    probes(*gate(target, exact=True))
    require(container() == expected and files_match(target) and config_digest() == target['config'])
    phase('read-only probes passed (isolated OAuth acceptance is separate)')


def deploy(action, candidate):
    state = json.loads(JOURNAL.read_text()) if JOURNAL.exists() else {}
    current, pending = state.get('current'), state.get('pending')
    image, status, health = container()
    phase(f'container={status} pending={bool(pending)}')
    for key in ('current', 'pending'):
        snapshot = state.get(key)
        if snapshot:
            phase(f'{key}: image-match={snapshot["image"] == image} files-match={files_match(snapshot)}')
    if action == 'check':
        if pending:
            phase('interrupted switch: checking compatibility with last accepted version')
            gate(current, exact=True)
            phase('last accepted history compatible; use --rollback to recheck and restore')
            raise ValueError
        require(current)
        accept(current)
        return
    if not current:
        require(not JOURNAL.exists() and action == 'deploy' and status == 'running' and health == 'healthy')
        current = dict(image=image, config=config_digest(),
                       env=Path('.env').read_text(), compose=Path('compose.yaml').read_text())
        require(inspect_image(tag(current)) == image)
        run('docker', 'tag', image, pin(image))
        state['current'] = current
    if not pending:
        require(files_match(current) and image == current['image'])
    else:
        require(image in (None, current['image'], pending['image'], pending['source']))
    retain(state, image)
    if action == 'deploy':
        phase('artifact validation and image load')
        target = candidate
        target.update(image=receive(candidate, current), config=config_digest(), rollback=False)
        phase('production config and migration prefix')
        evidence = history(target['image'])
        target.update(migrations=evidence['compiled'], before=evidence['applied'])
        if target['before'] != target['migrations']:
            phase('checking private backup reference')
            target['backup'] = backup_reference()
            # A previous upgrade's recovery point predates the current schema.
            for prior in (pending, current):
                if prior and prior.get('migrations') == target['before']:
                    require(prior.get('backup') != target['backup'])
        else:
            # A failed switch may already have committed this history. Preserve its
            # recovery point even when a forward fix replaces the pending snapshot.
            for prior in (pending, current):
                if (prior and prior.get('backup') and prior['config'] == target['config']
                        and prior['migrations'] == target['migrations']):
                    target['backup'] = prior['backup']
                    break
    elif action == 'rollback':
        phase('rollback compatibility (exact manifest, checksums and config required)')
        target = dict(current if pending else state['previous'], rollback=True)
        gate(target, exact=True)
    else:
        require(action == 'resume' and pending)
        target = pending
        gate(target, exact=target['rollback'])
    phase('validating Compose')
    env, file = STORE / 'candidate.env', STORE / 'candidate.yaml'
    atomic(env, target['env'])
    atomic(file, target['compose'])
    require(compose(env, file, 'config', '--images') == tag(target))
    require(target['config'] == config_digest())
    target['source'] = image
    state['pending'] = target
    atomic(JOURNAL, json.dumps(state))
    phase('single-instance switch: stopping current service')
    if image and status != 'created':
        run('docker', 'stop', '--time', '45', SERVICE, timeout=55)
        require(container()[:2] == (image, 'exited'))
    phase('checking migration history after stop')
    gate(target, exact=target['rollback'])
    run('docker', 'tag', target['image'], tag(target))
    require(inspect_image(tag(target)) == target['image'])
    atomic(Path('compose.yaml'), target['compose'])
    atomic(Path('.env'), target['env'])
    phase('starting Compose')
    compose('.env', 'compose.yaml', 'up', '-d', '--no-build', '--force-recreate',
            '--wait', '--wait-timeout', '120', 'pero', timeout=150)
    phase('verifying actual image and committed history')
    accept(target)
    if any(target[key] != current[key] for key in ('image', 'env', 'compose', 'config')):
        state['previous'] = current
    target.pop('source')
    target.pop('rollback')
    state['current'] = state.pop('pending')
    atomic(JOURNAL, json.dumps(state))
    phase('accepted')
    try:
        retain(state)
    except subprocess.SubprocessError:
        phase('image pin cleanup failed; next deployment will retry before switching')


def expired(*_):
    raise TimeoutError


def main():
    os.umask(0o077)
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(600)
    directory, action, payload = sys.argv[1:]
    os.chdir(directory)
    require(Path.cwd() != Path('/'))
    for name in ('config', 'logs'):
        require(Path(name).is_dir() and not Path(name).is_symlink())
    for name in ('.env', 'compose.yaml', '.pero-lock', STORE):
        require(not Path(name).is_symlink())
    os.environ.pop('PERO_IMAGE_TAG', None)
    phase('acquiring release lock')
    global lock
    with LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        STORE.mkdir(exist_ok=True, mode=0o700)
        require(STORE.stat().st_uid == os.getuid() and not STORE.stat().st_mode & 0o077)
        deploy(action, json.loads(payload))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        phase('FAILED. No automatic downgrade. Check --check and backup; resume or fix forward. '
              'Unknown/incompatible DB: controlled recovery only; reconcile post-backup writes.')
        sys.exit(1)
