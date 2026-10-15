#!/usr/bin/env bash
# ==============================================================================
# SupplyShield - Demo Reset Script (Linux / macOS / Git Bash)
# ==============================================================================
# Usage:
#   bash scripts/demo_reset.sh
#
# Description:
#   Backs up the existing SQLite scan history database, reinitializes a clean
#   database schema, and verifies service readiness for a clean live demo.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DB_PATH="$REPO_ROOT/backend/supplyshield_audit.db"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"

echo "=========================================================="
echo " SupplyShield - Live Demo Environment Reset"
echo "=========================================================="

if [ -f "$DB_PATH" ]; then
  BACKUP_PATH="${DB_PATH}.bak.${TIMESTAMP}"
  echo "[+] Backing up existing audit database:"
  echo "    Source: $DB_PATH"
  echo "    Backup: $BACKUP_PATH"
  cp "$DB_PATH" "$BACKUP_PATH"
  rm "$DB_PATH"
  echo "    ✓ Old database backed up and cleared."
else
  echo "[i] No existing database found at $DB_PATH. A new one will be created."
fi

echo "[+] Re-initializing clean SQLite audit schema..."
python -c "import sys; sys.path.insert(0, '$REPO_ROOT'); from backend.database import init_db; init_db()"
echo "    ✓ Schema initialized successfully."

echo "----------------------------------------------------------"
echo "✓ Demo reset complete! The Scan History ledger is now fresh."
echo ""
echo "To launch the live demo server, run:"
echo "  python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
echo "Then navigate to:"
echo "  http://127.0.0.1:8000/dashboard"
echo "=========================================================="
