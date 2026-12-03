#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required." >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "Node.js 20+ is required." >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "npm is required." >&2; exit 1; }
node -e 'if (Number(process.versions.node.split(".")[0]) < 20) process.exit(1)' || { echo "Node.js 20 or newer is required." >&2; exit 1; }

python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
PY

if [[ ! -f backend/.env ]]; then
  cp backend/.env.example backend/.env
  python3 - <<'PY'
from pathlib import Path
import secrets
path = Path("backend/.env")
text = path.read_text(encoding="utf-8")
password = secrets.token_urlsafe(24)
secret = secrets.token_hex(32)
text = text.replace("replace-with-a-long-random-secret", secret)
text = text.replace("replace-with-a-unique-strong-password", password)
path.write_text(text, encoding="utf-8")
path.chmod(0o600)
credentials = Path(".local-admin-credentials.txt")
credentials.write_text(
    "Local development login\nUsername: admin\nPassword: " + password + "\n",
    encoding="utf-8",
)
credentials.chmod(0o600)
print("Created backend/.env with generated local secrets.")
print("Local admin credentials saved to .local-admin-credentials.txt (keep it private).")
PY
else
  echo "backend/.env already exists; leaving it unchanged."
fi

if [[ ! -d backend/.venv ]]; then
  python3 -m venv backend/.venv
fi
backend/.venv/bin/python -m pip install -r backend/requirements.txt -r ml-engine/requirements.txt

if [[ ! -d frontend/node_modules ]]; then
  (cd frontend && npm install --no-audit --no-fund)
fi

echo
echo "Setup complete. Start the API in one terminal:"
echo "  cd \"$ROOT/backend\" && source .venv/bin/activate && uvicorn app.main:app --reload"
echo "Start the frontend in another terminal:"
echo "  cd \"$ROOT/frontend\" && npm run dev"
echo "Then open http://localhost:5173"
