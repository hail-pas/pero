#!/usr/bin/env python3
"""Test config packaging and release scripts without real Docker or storage access."""

import fcntl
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


class LocalImageBuildTest(unittest.TestCase):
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
            **os.environ,
            "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"],
            "FAKE_DOCKER_LOG": str(self.calls),
        }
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
            Path(str(self.archive) + ".sha256").read_text().splitlines(),
            [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(self.archive.parent)}"
             for path in [self.archive, self.image_env, self.root / "deploy/pero/compose.yaml"]],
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


class ProductionDeployTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = self.root / "pero's runtime"
        self.release = self.root / 'deploy'
        for path in ('config', 'logs'):
            (self.runtime / path).mkdir(parents=True)
        (self.release / 'pero').mkdir(parents=True)
        self.compose = ROOT / 'deploy/pero/compose.yaml'
        shutil.copy2(self.compose, self.runtime)
        shutil.copy2(self.compose, self.release / 'pero')
        self.config = self.runtime / 'config/production.toml'
        self.config.write_text('private-config-sentinel')
        (self.runtime / 'config/default.toml').write_text('# defaults')
        self.log = self.runtime / 'logs/old.log'
        self.log.write_text('previous logs')
        self.backup = self.runtime / '.pero-backup-ref'
        self.backup.write_text('private-backup-sentinel')
        self.backup.chmod(0o600)
        self.env_file = self.runtime / '.env'
        self.env_file.write_text('PERO_IMAGE_TAG=git-000000000000\n')
        self.engine = self.root / 'engine.json'
        self.calls = self.root / 'calls'
        self.history = [['001_init.sql', 'a'*64], ['002_base.sql', 'b'*64]]
        installed = 'sha256:' + '0'*64
        self.engine.write_text(json.dumps({
            'images': {'pero-user-center:git-000000000000': installed},
            'compiled': {installed: self.history}, 'db': self.history,
            'running': installed, 'status': 'running',
        }))
        self.journal = self.runtime / '.pero-release/state.json'
        self.archive = self.release / 'pero-user-center-linux-amd64.tar.gz'
        self.package('1')
        for command in ('ssh', 'docker', 'curl'):
            exe = self.root / command
            exe.write_text(f'#!{sys.executable}\n' + (ROOT / 'tests/release_fixture.py').read_text())
            exe.chmod(0o700)

    def package(self, digit, history=None, tag=None):
        tag = 'git-' + (tag or digit)*12
        self.archive.write_text(json.dumps({
            'tag': 'pero-user-center:' + tag, 'id': 'sha256:' + digit*64,
            'compiled': history or self.history,
        }))
        env = self.release / 'pero-image.env'
        env.write_text(f'PERO_IMAGE_TAG={tag}\n')
        Path(str(self.archive) + '.sha256').write_text(''.join(
            f'{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.relative_to(self.release)}\n'
            for file in (self.archive, env, self.release / 'pero/compose.yaml')
        ))

    def invoke(self, action=None, fault='', success=True):
        self.calls.write_text('')
        result = subprocess.run(
            [sys.executable, ROOT / 'scripts/deploy-docker-over-ssh.py', action or self.release],
            env={**os.environ, 'PATH': str(self.root) + os.pathsep + os.environ['PATH'],
                 'FAKE_ROOT': str(self.root), 'FAULT': fault, 'PERO_SSH_HOST': 'fixture',
                 'PERO_SSH_USER': 'fixture', 'PERO_SSH_PRIVATE_KEY': 'private-key-sentinel',
                 'PERO_SSH_KNOWN_HOSTS': 'fixture', 'PERO_DEPLOY_DIR': str(self.runtime)},
            capture_output=True, text=True, timeout=25,
        )
        self.assertNotIn('sentinel', result.stderr + result.stdout)
        if os.environ.get('PERO_DRILL_TIMINGS') == '1':
            print(action or 'deploy', fault or 'normal', result.stdout, sep='\n')
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertEqual(self.log.read_text(), 'previous logs')
        self.assertFalse(list(self.runtime.glob('.pero-incoming.*')))
        return self.calls.read_text()

    def state(self):
        return json.loads(self.journal.read_text())

    def test_release_and_installed_rollback_refusal(self):
        calls = self.invoke()
        self.assertIn('image load', calls)
        self.assertIn('--no-build', calls)
        self.assertIn('/.well-known/openid-configuration', calls)
        self.assertIn('/api/oauth2/jwks', calls)
        self.assertIn('/sso/login', calls)
        self.assertEqual(self.config.read_text(), 'private-config-sentinel')
        self.assertEqual(self.env_file.read_bytes(), (self.release / 'pero-image.env').read_bytes())
        self.assertEqual((self.runtime / 'compose.yaml').read_bytes(), self.compose.read_bytes())
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.journal.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.state()['previous']['image'], 'sha256:' + '0'*64)
        self.assertNotIn('migrations', self.state()['previous'])
        self.assertNotIn('before', self.state()['previous'])
        self.assertNotIn(' up ', self.invoke('--rollback', success=False))
        self.assertNotIn(' up ', self.invoke('--check'))

    def test_missing_release_evidence_and_corrupt_journal_fail_before_stopping(self):
        self.invoke()
        self.package('2')
        self.invoke()
        state = self.state()
        del state['previous']['before']
        self.journal.write_text(json.dumps(state))
        self.assertNotIn('docker stop', self.invoke('--rollback', success=False))
        self.journal.write_text('{}')
        self.assertNotIn('image load', self.invoke(success=False))

    def test_corruption_and_mutex_before_switch(self):
        for path in (self.archive, self.release / 'pero-image.env', self.release / 'pero/compose.yaml'):
            old = path.read_bytes()
            path.write_bytes(old + b'corrupt')
            self.assertNotIn('image load', self.invoke(success=False))
            path.write_bytes(old)
        with (self.runtime / '.pero-lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertNotIn('image load', self.invoke(success=False))
        self.assertFalse(self.journal.exists())

    def test_preflight_leaves_running_service_untouched(self):
        self.invoke()
        original = self.journal.read_bytes()
        self.package('2', self.history + [['003_upgrade.sql', 'c'*64]])
        for fault in ('bad-config', 'compose', 'platform', 'empty-kid', ''):
            if not fault:
                self.backup.unlink()
            calls = self.invoke(fault=fault, success=False)
            self.assertNotIn('docker stop', calls)
            self.assertNotIn(' up ', calls)
            self.assertEqual(self.journal.read_bytes(), original)

    def test_compatible_rollback_after_failed_candidate_and_reused_tag(self):
        self.invoke()
        self.package('2')
        self.invoke()
        self.package('3', tag='2')
        self.invoke(fault='startup', success=False)
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '2'*64)
        self.invoke('--rollback')
        self.assertEqual(json.loads(self.engine.read_text())['running'], 'sha256:' + '2'*64)
        self.assertEqual(self.state()['previous']['image'], 'sha256:' + '1'*64)
        self.invoke('--rollback')
        self.assertEqual(json.loads(self.engine.read_text())['running'], 'sha256:' + '1'*64)
        self.assertLessEqual(len([k for k in json.loads(self.engine.read_text())['images'] if k.startswith('pero-release:')]), 2)

    def test_same_image_new_tag_preserves_previous_pair_across_retry(self):
        self.invoke()
        first = self.env_file.read_bytes()
        self.package('1', tag='2')
        self.invoke()
        self.invoke()
        self.invoke('--rollback')
        self.assertEqual(self.env_file.read_bytes(), first)
        self.assertEqual(self.state()['previous']['env'], 'PERO_IMAGE_TAG=git-222222222222\n')

    def test_config_change_does_not_authorize_rollback_with_drift(self):
        self.invoke()
        self.package('2')
        self.invoke()
        self.config.write_text('updated-private-config-sentinel')
        self.invoke()
        self.assertNotIn('docker stop', self.invoke('--rollback', success=False))
        self.config.write_text('private-config-sentinel')
        self.invoke('--rollback')
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '2'*64)

    def test_interrupted_forward_fix_keeps_running_source_pin_until_switch(self):
        self.invoke()
        self.package('2')
        self.invoke(fault='startup', success=False)
        self.package('3', tag='2')
        self.invoke(fault='restart', success=False)
        self.invoke('--resume')
        engine = json.loads(self.engine.read_text())
        self.assertEqual(engine['running'], 'sha256:' + '3'*64)
        self.assertNotIn('pero-release:' + '2'*64, engine['images'])

    def test_interrupted_pair_and_rollback_business_failure(self):
        self.invoke()
        self.package('2')
        calls = self.invoke(fault='interrupt-pair', success=False)
        self.assertNotIn(' up ', calls)
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '1'*64)
        self.assertEqual(self.state()['pending']['image'], 'sha256:' + '2'*64)
        self.assertTrue(self.env_file.is_dir())
        self.env_file.rmdir()
        self.invoke('--check', success=False)
        self.invoke('--resume')
        self.assertEqual(self.env_file.read_bytes(), (self.release / 'pero-image.env').read_bytes())
        self.invoke('--rollback', fault='jwks', success=False)
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '2'*64)
        self.invoke('--resume')
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '1'*64)

    def test_backup_survives_interrupted_forward_fix_and_redeploy(self):
        self.invoke()
        upgraded = self.history + [['003_upgrade.sql', 'c'*64]]
        self.package('2', upgraded)
        self.invoke(fault='login', success=False)
        self.backup.unlink()
        self.package('3', upgraded)
        self.invoke(fault='startup', success=False)
        self.assertEqual(self.state()['pending']['backup'], 'private-backup-sentinel')
        self.invoke('--resume')
        self.invoke()
        self.assertEqual(self.state()['current']['backup'], 'private-backup-sentinel')
        self.assertNotIn('docker stop', self.invoke('--rollback', success=False))

    def test_new_migration_needs_a_new_backup_and_resume_rechecks_it(self):
        upgraded = self.history + [['003_upgrade.sql', 'c'*64]]
        self.package('2', upgraded)
        self.invoke()
        self.package('3', upgraded + [['004_upgrade.sql', 'd'*64]])
        self.assertNotIn('docker stop', self.invoke(success=False))
        self.backup.write_text('second-backup-sentinel')
        self.invoke(fault='startup', success=False)
        self.backup.unlink()
        self.assertNotIn('docker stop', self.invoke('--resume', success=False))
        self.backup.write_text('second-backup-sentinel')
        self.backup.chmod(0o600)
        self.invoke('--resume')

    def test_unknown_and_newer_history_fail_closed(self):
        self.invoke()
        self.package('2', self.history + [['003_upgrade.sql', 'c'*64]])
        self.invoke(fault='login', success=False)
        self.assertNotIn('docker stop', self.invoke('--rollback', success=False))
        self.invoke('--resume')
        for db in ([], [['001_init.sql', 'f'*64]], self.history + [['099_unknown.sql', 'd'*64]]):
            state = json.loads(self.engine.read_text())
            state['db'] = db
            self.engine.write_text(json.dumps(state))
            self.assertNotIn('docker stop', self.invoke('--rollback', success=False))
        state['db'] = self.history
        self.engine.write_text(json.dumps(state))
        self.config.write_text('changed')
        self.assertNotIn('docker stop', self.invoke('--rollback', success=False))

    def test_history_race_and_failed_stop(self):
        self.invoke()
        self.package('2')
        self.invoke()
        self.assertNotIn(' up ', self.invoke('--rollback', fault='restart', success=False))
        self.assertNotIn(' up ', self.invoke('--resume', fault='commit-at-stop', success=False))

    def test_business_probes_and_image_mismatch(self):
        self.invoke()
        for fault in ('timeout', 'discovery', 'login', 'jwks', 'old-jwks', 'wrong-key', 'script-mime', 'json-mime'):
            calls = self.invoke('--check', fault=fault, success=False)
            self.assertLessEqual(calls.count('/ready'), 3)
        self.package('2')
        self.invoke(fault='mismatch', success=False)
        self.assertEqual(self.state()['current']['image'], 'sha256:' + '1'*64)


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
