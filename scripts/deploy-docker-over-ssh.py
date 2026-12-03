#!/usr/bin/env python3
"""Deploy the built Docker image and Compose files to ECS over SSH."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ARCHIVE = "pero-user-center-linux-amd64.tar.gz"
REMOTE_DEPLOY = """set -eu
cd -- "$1"
incoming=$(mktemp -d .pero-incoming.XXXXXXXXXX)
trap 'rm -rf -- "$incoming"' EXIT
tar -xf - -C "$incoming"
(cd -- "$incoming" && sha256sum -c --strict "$2.sha256")
docker image load -i "$incoming/$2"
mv -f -- "$incoming/pero/compose.yaml" compose.yaml
mv -f -- "$incoming/pero-image.env" .env
unset PERO_IMAGE_TAG
docker compose --env-file .env -f compose.yaml up -d --no-build --wait --wait-timeout 120 pero
"""


def deploy(release):
    host = os.environ["PERO_SSH_HOST"]
    user = os.environ["PERO_SSH_USER"]
    directory = os.environ["PERO_DEPLOY_DIR"]
    key = os.environ.pop("PERO_SSH_PRIVATE_KEY")
    known_hosts = os.environ.pop("PERO_SSH_KNOWN_HOSTS")
    if not all((host, user, key, known_hosts)):
        raise ValueError("Set the production SSH host, user, private key, and known hosts.")
    if not directory.startswith("/") or directory == "/":
        raise ValueError("PERO_DEPLOY_DIR must be an absolute path to the Compose directory.")

    remote_command = shlex.join(["sh", "-c", REMOTE_DEPLOY, "pero-deploy", directory, ARCHIVE])
    with tempfile.TemporaryDirectory() as temporary:
        ssh_dir = Path(temporary)
        key_file = ssh_dir / "key"
        key_file.write_text(key.rstrip("\n") + "\n")
        known_hosts_file = ssh_dir / "known_hosts"
        known_hosts_file.write_text(known_hosts.rstrip("\n") + "\n")
        ssh = [
            "ssh", "-T", "-F", "/dev/null", "-l", user,
            "-p", os.environ.get("PERO_SSH_PORT") or "22", "-i", str(key_file),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts_file}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
            "--", host, remote_command,
        ]
        with subprocess.Popen(ssh, stdin=subprocess.PIPE) as session:
            with session.stdin:
                subprocess.run(
                    [
                        "tar", "-cf", "-", "-C", release, ARCHIVE, f"{ARCHIVE}.sha256",
                        "pero-image.env", "pero/compose.yaml",
                    ],
                    stdout=session.stdin,
                    check=True,
                )
            status = session.wait()
            if status:
                raise ValueError(f"Remote deployment failed (SSH exit status {status}).")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        deploy(sys.argv[1])
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
