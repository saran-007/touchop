#!/usr/bin/env bash
# Zero-dependency installer for touchop (works on macOS, Linux, Fly.io Sprites, Docker, WSL).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_ROOT="${TOUCHOP_INSTALL_DIR:-$HOME/.local/share/touchop}"
BIN_DIR="${TOUCHOP_BIN_DIR:-$HOME/.local/bin}"

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
        PYTHON_BIN="$cand"
        break
      fi
    fi
  done
fi

if [[ -z "$PYTHON_BIN" ]]; then
  echo "error: Python 3.9+ is required." >&2
  exit 1
fi

mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
rm -rf "$INSTALL_ROOT/touchop"
cp -R "$REPO_DIR/touchop" "$INSTALL_ROOT/touchop"

cat > "$BIN_DIR/touchop" <<EOF
#!${PYTHON_BIN}
import sys
sys.path.insert(0, "${INSTALL_ROOT}")
from touchop.cli import main
raise SystemExit(main())
EOF
chmod 755 "$BIN_DIR/touchop"

echo "Installed touchop to $BIN_DIR/touchop (using $PYTHON_BIN)"
echo "Run: touchop --help"
