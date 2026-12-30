#!/usr/bin/env python3
"""Test config packaging and release scripts without real Docker or storage access."""

import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class DockerDeployTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for directory in (
            "scripts",
            "services/user-center/config",
            "local/deploy/pero/config/keys",
        ):
            (self.root / directory).mkdir(parents=True)
        shutil.copytree(ROOT / "deploy/pero", self.root / "deploy/pero")
        shutil.copy2(ROOT / "scripts/package-production-config.sh", self.root / "scripts")
        shutil.copy2(ROOT / ".gitignore", self.root / ".gitignore")
        shutil.copy2(
            ROOT / "services/user-center/config/default.toml",
            self.root / "services/user-center/config/default.toml",
        )
        self.config = self.root / "local/deploy/pero/config"
        (self.config / "production.toml").write_text(
            '[database]\nurl="postgres://fixture:dummy@127.0.0.1:5432/fixture"\n'
            'encrypt_key="fixture-encryption"\n[log]\nmax_files=14\n'
        )
        (self.config / "bootstrap.toml").write_text('[admin]\nusername="fixture"\n')
        for file in ("keys/private.pem", "keys/public.pem"):
            (self.config / file).write_text("non-secret test fixture")
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.env = {**os.environ, "PERO_PYTHON": sys.executable}
        self.archive = self.root / "deploy/pero-config.tar.gz"

    def run_packager(self, *arguments):
        return subprocess.run(
            [
                "bash",
                str(self.root / "scripts/package-production-config.sh"),
                *arguments,
            ],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
        )

    def test_private_config_only_archive_and_permissions(self):
        result = self.run_packager()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.archive) as archive:
            self.assertTrue(
                all(
                    name == "config" or name.startswith("config/")
                    for name in archive.getnames()
                )
            )
            production = tomllib.loads(
                archive.extractfile("config/production.toml").read().decode()
            )
            self.assertEqual(
                production["database"]["encrypt_key"], "fixture-encryption"
            )
            self.assertNotIn("notification", production)
            self.assertEqual(archive.extractfile("config/production.toml").read(),
                             (self.config / "production.toml").read_bytes())
            defaults = tomllib.loads(archive.extractfile("config/default.toml").read().decode())
            self.assertIn("notification", defaults)
            self.assertEqual(production["log"]["max_files"], 14)
            self.assertEqual(archive.getmember("config").mode, 0o700)
            for name in (
                "production.toml",
                "bootstrap.toml",
                "keys/private.pem",
                "keys/public.pem",
            ):
                self.assertEqual(archive.getmember("config/" + name).mode, 0o600)
            self.assertEqual(
                archive.extractfile("config/keys/private.pem").read(),
                b"non-secret test fixture",
            )
        checksum = Path(str(self.archive) + ".sha256").read_text().split()
        self.assertEqual(
            checksum,
            [hashlib.sha256(self.archive.read_bytes()).hexdigest(), self.archive.name],
        )
        self.assertEqual(list((self.root / "deploy").glob(".pero-config.*")), [])

    def test_runtime_optional_settings_survive_packaging(self):
        path = self.config / "production.toml"
        path.write_text(
            path.read_text()
            + """
[server.cors]
allow_origins = ["https://app.example.test"]
allow_credentials = true
[sso]
cookie_domain = "example.test"
session_touch_interval_seconds = 5
[http_config]
timeout_secs = 12
[http_config.retry]
enabled = true
max_retries = 2
[notification.smtp]
host = "smtp.example.test"
port = 587
security = "starttls"
password = "fixture-password"
[notification.sms]
account_sid = "AC00000000000000000000000000000000"
auth_token = "fixture-token"
from = "+12025550123"
"""
        )
        self.assertEqual(self.run_packager().returncode, 0)
        with tarfile.open(self.archive) as archive:
            production = tomllib.loads(
                archive.extractfile("config/production.toml").read().decode()
            )
        self.assertEqual(
            production["server"]["cors"]["allow_origins"], ["https://app.example.test"]
        )
        self.assertTrue(production["server"]["cors"]["allow_credentials"])
        self.assertEqual(production["sso"]["cookie_domain"], "example.test")
        self.assertEqual(production["sso"]["session_touch_interval_seconds"], 5)
        self.assertEqual(production["http_config"]["timeout_secs"], 12)
        self.assertTrue(production["http_config"]["retry"]["enabled"])
        self.assertEqual(production["http_config"]["retry"]["max_retries"], 2)
        self.assertEqual(
            production["notification"]["smtp"]["password"], "fixture-password"
        )
        self.assertEqual(
            production["notification"]["sms"]["auth_token"], "fixture-token"
        )

    def test_invalid_config_preserves_previous_package(self):
        self.assertEqual(self.run_packager().returncode, 0)
        previous = self.archive.read_bytes()
        checksum = Path(str(self.archive) + ".sha256").read_bytes()
        (self.config / "production.toml").write_text("not valid TOML!")
        self.assertNotEqual(self.run_packager().returncode, 0)
        self.assertEqual(self.archive.read_bytes(), previous)
        self.assertEqual(Path(str(self.archive) + ".sha256").read_bytes(), checksum)
        self.assertEqual(list((self.root / "deploy").glob(".pero-config.*")), [])

    def test_missing_key_stops_before_packaging(self):
        (self.config / "keys/private.pem").unlink()
        self.assertNotEqual(self.run_packager().returncode, 0)
        self.assertFalse(self.archive.exists())

    def test_rejects_invalid_types_without_logging_values(self):
        self.env["PYTHONOPTIMIZE"] = "1"
        (self.config / "production.toml").write_text(
            '[database]\nencrypt_key = { "part.one" = "private-fixture" }\n'
        )
        result = self.run_packager()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("configuration type", result.stderr)
        self.assertNotIn("private-fixture", result.stdout + result.stderr)
        self.assertFalse(self.archive.exists())

    def test_unknown_sections_and_malformed_bootstrap_stop_packaging(self):
        for name, value in (("bootstrap.toml", "private-fixture!"),
                            ("production.toml", '[unknown]\nkey="private-fixture"')):
            path = self.config / name
            original = path.read_bytes()
            path.write_text(value)
            result = self.run_packager()
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("private-fixture", result.stdout + result.stderr)
            self.assertFalse(self.archive.exists())
            path.write_bytes(original)

    def test_frontend_static_override_survives_packaging(self):
        path = self.config / "production.toml"
        path.write_text(
            path.read_text()
            + """
[frontend]
static_dir = "prd/ui/static"
"""
        )
        self.assertEqual(self.run_packager().returncode, 0)
        with tarfile.open(self.archive) as archive:
            production = tomllib.loads(
                archive.extractfile("config/production.toml").read().decode()
            )
        self.assertEqual(production["frontend"]["static_dir"], "prd/ui/static")

    def test_git_allows_templates_and_ignores_secrets_and_outputs(self):
        for path in (
            "deploy/pero/Dockerfile",
            "deploy/pero/Dockerfile.dockerignore",
            "deploy/pero/production.toml.example",
            "deploy/pero/initialize.py",
        ):
            result = subprocess.run(["git", "check-ignore", "-q", path], cwd=self.root)
            self.assertEqual(result.returncode, 1, path)
        for path in (
            "deploy/pero/config/production.toml",
            "deploy/pero/prd/user-center",
            "deploy/pero-config.tar.gz",
            "deploy/pero-config.tar.gz.sha256",
            "deploy/pero-image.env",
            "local/deploy/pero/config/keys/private.pem",
        ):
            result = subprocess.run(["git", "check-ignore", "-q", path], cwd=self.root)
            self.assertEqual(result.returncode, 0, path)


class ImageBuildFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "scripts").mkdir()
        (self.root / "bin").mkdir()
        (self.root / "deploy/pero").mkdir(parents=True)
        shutil.copy2(ROOT / "deploy/pero/compose.yaml", self.root / "deploy/pero")
        shutil.copy2(
            ROOT / "scripts/build-docker-image.sh",
            self.root / "scripts/build-docker-image.sh",
        )
        self.calls = self.root / "calls.jsonl"
        docker = self.root / "bin/docker"
        docker.write_text(
            "#!"
            + sys.executable
            + "\n"
            + """import json,os,sys
from pathlib import Path
args=sys.argv[1:]
with Path(os.environ['FAKE_DOCKER_LOG']).open('a') as stream:
    stream.write(json.dumps(args)+'\\n')
if args[:2]==['image','inspect']:
    print(os.environ.get('FAKE_PLATFORM','linux/amd64'))
elif args[:2]==['image','save']:
    if os.environ.get('FAKE_SAVE_FAIL'):sys.exit(2)
    sys.stdout.buffer.write(b'fixture docker save archive')
"""
        )
        docker.chmod(0o755)
        self.env = {
            k: v for k, v in os.environ.items() if not k.startswith(("PERO_", "FAKE_"))
        }
        self.env["PATH"] = str(self.root / "bin") + os.pathsep + os.environ["PATH"]
        self.env["FAKE_DOCKER_LOG"] = str(self.calls)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "Build fixture",
            ],
            check=True,
        )
        revision = subprocess.check_output(
            ["git", "-C", str(self.root), "rev-parse", "--short=12", "HEAD"], text=True
        ).strip()
        self.image_tag = "git-" + revision
        self.image = "pero-user-center:" + self.image_tag
        self.image_env = self.root / "deploy/pero-image.env"
        self.archive = self.root / "deploy/pero-user-center-linux-amd64.tar.gz"

    def build(self):
        return subprocess.run(
            ["bash", str(self.root / "scripts/build-docker-image.sh")],
            env=self.env,
            capture_output=True,
            text=True,
        )


class LocalImageBuildTest(ImageBuildFixture):
    def test_amd64_build_load_export_checksum(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        build = next(args for args in calls if args[:2] == ["buildx", "build"])
        self.assertEqual(build[build.index("--platform") + 1], "linux/amd64")
        self.assertIn("--load", build)
        self.assertEqual(build[build.index("-t") + 1], self.image)
        self.assertEqual(
            self.image_env.read_text(), "PERO_IMAGE_TAG=" + self.image_tag + "\n"
        )
        save = next(args for args in calls if args[:2] == ["image", "save"])
        self.assertEqual(save[save.index("--platform") + 1], "linux/amd64")
        self.assertEqual(save[-1], self.image)
        self.assertEqual(
            gzip.decompress(self.archive.read_bytes()), b"fixture docker save archive"
        )
        self.assertEqual(
            Path(str(self.archive) + ".sha256").read_text(),
            f"{hashlib.sha256(self.archive.read_bytes()).hexdigest()}  {self.archive.name}\n",
        )
        self.assertEqual(list((self.root / "deploy").glob(".pero-image.*")), [])

    def test_wrong_architecture_prevents_export(self):
        self.env["FAKE_PLATFORM"] = "linux/arm64"
        self.assertNotEqual(self.build().returncode, 0)
        self.assertFalse(self.archive.exists())
        self.assertFalse(self.image_env.exists())
        self.assertFalse(
            any(
                args[:2] == ["image", "save"]
                for args in map(json.loads, self.calls.read_text().splitlines())
            )
        )

    def test_failed_export_preserves_previous_package(self):
        self.assertEqual(self.build().returncode, 0)
        previous = self.archive.read_bytes()
        checksum = Path(str(self.archive) + ".sha256").read_bytes()
        previous_env = self.image_env.read_bytes()
        subprocess.run(
            [
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "Next build",
            ],
            check=True,
        )
        self.env["FAKE_SAVE_FAIL"] = "1"
        self.assertNotEqual(self.build().returncode, 0)
        self.assertEqual(self.archive.read_bytes(), previous)
        self.assertEqual(Path(str(self.archive) + ".sha256").read_bytes(), checksum)
        self.assertEqual(self.image_env.read_bytes(), previous_env)
        self.assertEqual(list((self.root / "deploy").glob(".pero-image.*")), [])


class ProductionDeployTest(ImageBuildFixture):
    def setUp(self):
        super().setUp()
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.bundle = self.root / "received.tar"
        self.env.update(
            PERO_SSH_HOST="fixture",
            PERO_SSH_USER="github-action",
            PERO_SSH_PRIVATE_KEY="private-key-sentinel",
            PERO_SSH_KNOWN_HOSTS="known-hosts-sentinel",
            FAKE_BUNDLE=str(self.bundle),
        )
        ssh = self.root / "bin/ssh"
        ssh.write_text(f"#!{sys.executable}\n" + """
import os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[-3:] == ['--', 'fixture', 'false']
assert args[args.index('-l') + 1] == 'github-action'
assert args[args.index('-p') + 1] == os.environ.get('FAKE_EXPECTED_PORT', '22')
assert 'StrictHostKeyChecking=yes' in args and 'IdentitiesOnly=yes' in args
assert 'PERO_SSH_PRIVATE_KEY' not in os.environ and 'PERO_SSH_KNOWN_HOSTS' not in os.environ
key = Path(args[args.index('-i') + 1])
assert key.stat().st_mode & 0o077 == 0
assert key.read_text().strip() == 'private-key-sentinel'
hosts = next(a.split('=', 1)[1] for a in args if a.startswith('UserKnownHostsFile='))
assert Path(hosts).read_text().strip() == 'known-hosts-sentinel'
Path(os.environ['FAKE_BUNDLE']).write_bytes(sys.stdin.buffer.read())
if os.getenv('FAKE_SSH_FAIL'):
    print('Invalid release archive member', file=sys.stderr)
    sys.exit(42)
""")
        ssh.chmod(0o700)

    def deploy(self):
        result = subprocess.run(
            [sys.executable, ROOT / "scripts/deploy-docker-over-ssh.py", "deploy"],
            cwd=self.root, env=self.env, text=True, capture_output=True, timeout=15,
        )
        self.assertNotIn("sentinel", result.stdout + result.stderr)
        return result

    def test_forced_command_receives_only_four_regular_files(self):
        (self.archive.parent / "pero-config.tar.gz").write_bytes(b"private config")
        (self.archive.parent / "pero/compose.yaml").write_text("# stale copy in artifact directory\n")
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stderr)
        # Match the ECS receiver's uncompressed stream and per-file limits.
        limits = {
            "pero-user-center-linux-amd64.tar.gz": 2 * 1024**3,
            "pero-user-center-linux-amd64.tar.gz.sha256": 256,
            "pero-image.env": 256,
            "pero/compose.yaml": 1024**2,
        }
        with tarfile.open(self.bundle, mode="r|") as bundle:
            for item in bundle:
                self.assertTrue(item.isfile())
                self.assertGreater(item.size, 0)
                self.assertLessEqual(item.size, limits.pop(item.name))
                base = ROOT / "deploy" if item.name == "pero/compose.yaml" else self.archive.parent
                self.assertEqual(bundle.extractfile(item).read(), (base / item.name).read_bytes())
        self.assertFalse(limits)

    def test_missing_file_stops_before_ssh(self):
        self.image_env.unlink()
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pero-image.env", result.stderr)
        self.assertFalse(self.bundle.exists())

    def test_legacy_checksum_stops_before_ssh(self):
        checksum = Path(str(self.archive) + ".sha256")
        with checksum.open("a") as manifest:
            manifest.write(f"{hashlib.sha256(self.image_env.read_bytes()).hexdigest()}  pero-image.env\n")
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("build-docker-image.sh", result.stderr)
        self.assertFalse(self.bundle.exists())

    def test_tar_failure_stops_before_ssh_even_after_writing_output(self):
        tar = self.root / "bin/tar"
        tar.write_text('#!/bin/sh\n/usr/bin/tar "$@" || exit 1\nexit 2\n')
        tar.chmod(0o700)
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tar exit 2", result.stderr)
        self.assertFalse(self.bundle.exists())

    def test_ssh_failure_preserves_server_diagnostic(self):
        self.env.update(FAKE_SSH_FAIL="1", PERO_SSH_PORT="2222", FAKE_EXPECTED_PORT="2222")
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid release archive member", result.stderr)
        self.assertIn("exit 42", result.stderr)


class InitializeTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "config/keys").mkdir(parents=True)
        self.url = "postgres://fixture:p%40ss@db.example:5432/pero"
        (self.root / "config/production.toml").write_text(
            '[database]\nurl="' + self.url + '"\n'
        )
        for file in ("bootstrap.toml", "keys/private.pem", "keys/public.pem"):
            (self.root / "config" / file).touch()
        spec = importlib.util.spec_from_file_location(
            "pero_initialize", ROOT / "deploy/pero/initialize.py"
        )
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def initialize(self, runner):
        with (
            patch.object(self.module.os, "chdir"),
            patch.object(
                self.module, "Path", side_effect=lambda path: self.root / path
            ),
            patch.object(self.module.subprocess, "run", runner),
        ):
            self.module.main()

    def test_bootstrap_owns_migration_and_provisioning(self):
        from unittest.mock import Mock

        runner = Mock(return_value=subprocess.CompletedProcess([], 0))
        self.initialize(runner)
        runner.assert_called_once()
        self.assertEqual(
            runner.call_args.args[0],
            ["prd/bootstrap", "--config-dir", "config", "--keys-dir", "config/keys"],
        )
        self.assertEqual(runner.call_args.kwargs["env"]["PERO_RUN_MODE"], "production")
        self.assertTrue(runner.call_args.kwargs["check"])

    def test_bootstrap_failure_stops_initialization(self):
        from unittest.mock import Mock

        runner = Mock(side_effect=subprocess.CalledProcessError(1, ["prd/bootstrap"]))
        with self.assertRaises(subprocess.CalledProcessError):
            self.initialize(runner)
        runner.assert_called_once()


if __name__ == "__main__":
    unittest.main()
