#!/usr/bin/env bash
# Package current defaults and private overrides separately.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_DIR="$ROOT/local/deploy/pero/config"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config-dir)
            [[ $# -ge 2 && -n "$2" ]] || { echo '--config-dir requires a directory' >&2; exit 1; }
            CONFIG_DIR="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: $0 [--config-dir DIR]"
            echo 'Packages config only; requires Python 3.11+ (PERO_PYTHON override). No Rust/Zig/Docker required.'
            exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done
PYTHON="${PERO_PYTHON:-python3}"
"$PYTHON" -c 'import sys
if sys.version_info < (3, 11):
    sys.exit("Python 3.11+ required; set PERO_PYTHON")'
CONFIG_DIR="$(cd "$CONFIG_DIR" && pwd)"
for file in production.toml bootstrap.toml keys/private.pem keys/public.pem; do
    test -s "$CONFIG_DIR/$file" || { echo "Missing $CONFIG_DIR/$file" >&2; exit 1; }
done
mkdir -p "$ROOT/deploy"
STAGE="$(mktemp -d "$ROOT/deploy/.pero-config.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/config/keys"
cp "$ROOT/services/user-center/config/default.toml" "$STAGE/config/"
cp "$CONFIG_DIR/production.toml" "$CONFIG_DIR/bootstrap.toml" "$STAGE/config/"
# Validate the staged files without printing private values or re-encoding TOML.
# Runtime configuration merges the two files and validates the complete schema.
"$PYTHON" -I - "$STAGE/config" <<'PYCONFIG'
from pathlib import Path
import sys
import tomllib

root = Path(sys.argv[1])
def read(name):
    try:
        with (root / name).open("rb") as source:
            return tomllib.load(source)
    except (ValueError, OSError):
        sys.exit(f"Invalid TOML in {name}")

defaults = read("default.toml")
overrides = read("production.toml")
read("bootstrap.toml")
if not overrides or overrides.keys() - defaults.keys():
    sys.exit("Empty or unknown production configuration section")
for section, fields in overrides.items():
    if not isinstance(fields, dict) or any(
        type(value) is not type(defaults[section][key])
        for key, value in fields.items() if key in defaults[section]
    ):
        sys.exit("Invalid production configuration type")
PYCONFIG
cp "$CONFIG_DIR/keys/private.pem" "$CONFIG_DIR/keys/public.pem" "$STAGE/config/keys/"
find "$STAGE/config" -type d -exec chmod 700 {} +
find "$STAGE/config" -type f -exec chmod 600 {} +
ARCHIVE=pero-config.tar.gz
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$STAGE/config.tar.gz" -C "$STAGE" config
mv -f "$STAGE/config.tar.gz" "$ROOT/deploy/$ARCHIVE"
chmod 600 "$ROOT/deploy/$ARCHIVE"
(cd "$ROOT/deploy" && shasum -a 256 "$ARCHIVE" > "$ARCHIVE.sha256")
echo "Private config: $ROOT/deploy/$ARCHIVE"
cat "$ROOT/deploy/$ARCHIVE.sha256"
echo 'Transfer over SSH; never commit this archive.'
