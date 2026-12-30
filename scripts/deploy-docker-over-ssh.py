#!/usr/bin/env python3
"""Send a Pero release to the deployment command bound to the project's SSH key."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ARCHIVE = 'pero-user-center-linux-amd64.tar.gz'
CHECKSUM = ARCHIVE + '.sha256'
ARTIFACTS = (ARCHIVE, CHECKSUM, 'pero-image.env')
DEPLOY = Path(__file__).resolve().parents[1] / 'deploy'
COMPOSE = 'pero/compose.yaml'


def package(release, bundle):
    for name in (*ARTIFACTS, COMPOSE):
        path = (DEPLOY if name == COMPOSE else release) / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            sys.exit(f'Missing or invalid release file: {path}')

    # Reject old multi-file manifests. The server verifies the image digest.
    checksum = release / CHECKSUM
    pattern = rb'[0-9a-f]{64}[ \t]+' + re.escape(ARCHIVE.encode()) + rb'\r?\n?'
    if checksum.stat().st_size > 256 or not re.fullmatch(pattern, checksum.read_bytes()):
        sys.exit(f'Expected one image checksum in {CHECKSUM}. Rebuild with scripts/build-docker-image.sh.')

    # Always take Compose from the checkout. Ignore ambient tar options and macOS metadata.
    tar = ['tar', '--format=ustar', '-cf', '-', '-C', release, *ARTIFACTS, '-C', DEPLOY, COMPOSE]
    tar_env = {'PATH': os.environ.get('PATH', os.defpath), 'COPYFILE_DISABLE': '1'}
    result = subprocess.run(tar, stdout=bundle, env=tar_env)
    if result.returncode:
        sys.exit(f'Release packaging failed (tar exit {result.returncode}).')
    bundle.seek(0)


def deploy(release):
    host = os.environ['PERO_SSH_HOST']
    user = os.environ['PERO_SSH_USER']
    key = os.environ.pop('PERO_SSH_PRIVATE_KEY')
    known_hosts = os.environ.pop('PERO_SSH_KNOWN_HOSTS')
    if not all(value.strip() for value in (host, user, key, known_hosts)):
        sys.exit('Missing SSH host, user, private key or known hosts.')

    # The receiver may switch the running service as soon as it gets a complete tar.
    with tempfile.TemporaryDirectory() as temporary, tempfile.TemporaryFile(dir=temporary) as bundle:
        package(release, bundle)
        key_file = Path(temporary) / 'key'
        key_file.write_text(key.rstrip('\n') + '\n')
        known_hosts_file = Path(temporary) / 'known_hosts'
        known_hosts_file.write_text(known_hosts.rstrip('\n') + '\n')
        ssh = [
            'ssh', '-T', '-F', '/dev/null', '-l', user,
            '-p', os.environ.get('PERO_SSH_PORT') or '22', '-i', str(key_file),
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts_file}',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=15',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4',
            # The forced command replaces "false". Without it, never feed tar to a login shell.
            '--', host, 'false',
        ]
        result = subprocess.run(ssh, stdin=bundle, timeout=635)
        if result.returncode:
            sys.exit(f'SSH deployment failed (exit {result.returncode}).')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path, help='directory containing the image, checksum and tag')
    args = parser.parse_args()
    try:
        deploy(args.release)
    except KeyError as error:
        sys.exit(f'Missing environment variable: {error.args[0]}')
    except subprocess.TimeoutExpired:
        sys.exit('SSH deployment timed out. Verify the running service before retrying.')
    except OSError as error:
        sys.exit(f'Deployment failed: {error}')
