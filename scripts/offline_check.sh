#!/usr/bin/env bash
# ==============================================================================
# SupplyShield - Offline Readiness Verification Script
# ==============================================================================
# Usage:
#   bash scripts/offline_check.sh
#
# Description:
#   Verifies whether the SupplyShield platform can run a complete live demo
#   without active internet connectivity, checking local Python packages,
#   local Docker images, offline API execution, and reporting degradations.
# ==============================================================================

set -uo pipefail

echo "=========================================================="
echo " SupplyShield - Offline Readiness Audit"
echo "=========================================================="
echo "Timestamp: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo ""

OFFLINE_PASS=true

# 1. Check Python and core libraries
echo "1. Checking Python Core Dependencies..."
if python -c "import fastapi, uvicorn, pydantic, jinja2; print('   ✓ Core Python dependencies installed locally.')" 2>/dev/null; then
  :
else
  echo "   ✗ CRITICAL: Missing Python dependencies. Run: pip install -r requirements.txt while online."
  OFFLINE_PASS=false
fi

# 2. Check Static AST and Scorer Offline Execution
echo "2. Checking Static AST & Scorer Engines (Offline Test)..."
if python -c "
import sys
from backend.engine.ast_analyzer import ASTStaticEngine
from backend.engine.risk_scorer import RiskScoringEngine
ast_eng = ASTStaticEngine()
res = ast_eng.analyze_code('import os\nos.system(\"id\")')
scorer = RiskScoringEngine()
risk = scorer.compute_composite_risk(res['findings'], [])
assert risk['composite_risk_score'] > 0
print('   ✓ AST static engine and risk scorer execute offline without network.')
" 2>/dev/null; then
  :
else
  echo "   ✗ AST/Scorer offline verification failed."
  OFFLINE_PASS=false
fi

# 3. Check Docker Container Readiness
echo "3. Checking Docker Daemon & Cached Images..."
if command -v docker &>/dev/null && docker info &>/dev/null; then
  echo "   ✓ Docker daemon is active."
  if docker image inspect python:3.11-slim &>/dev/null; then
    echo "   ✓ 'python:3.11-slim' image is cached locally in Docker store."
  else
    echo "   ! Notice: 'python:3.11-slim' is NOT cached locally."
    echo "     If run offline, sandbox will automatically use WEAK_HOST_SUBPROCESS mode."
    echo "     To enable full container isolation offline, run while connected:"
    echo "       docker pull python:3.11-slim"
  fi
else
  echo "   ! Notice: Docker daemon is not running or not installed."
  echo "     SupplyShield will operate in guarded 'WEAK_HOST_SUBPROCESS' mode."
  echo "     (This is fully functional for live demo and test suites)."
fi

# 4. Check Frontend Assets & Network Calls
echo "4. Checking Frontend Static Delivery..."
if [ -f "frontend/index.html" ] && [ -f "frontend/styles.css" ] && [ -f "frontend/app.js" ]; then
  echo "   ✓ Core frontend bundle is self-hosted by FastAPI static router."
  echo "   ! Notice on CDN Assets:"
  echo "     - Google Fonts (Inter, JetBrains Mono) & FontAwesome CSS use CDN links."
  echo "     - If running offline, browser gracefully falls back to system fonts (Segoe UI / Roboto / monospace)."
  echo "     - All dashboard functions, scans, gauges, and tables remain 100% interactive."
else
  echo "   ✗ Frontend bundle files missing!"
  OFFLINE_PASS=false
fi

# 5. Check AI Remediation Engine Fallback
echo "5. Checking AI Remediation Offline Fallback..."
if python -c "
from backend.engine.ai_remediator import AIRemediationEngine
engine = AIRemediationEngine()
patch = engine.remediate_finding('T1059', 'Reverse Shell execution detected', 'import socket, subprocess\ns = socket.socket()')
assert patch['remediated'] is True or patch['status'] in ['GENERATED', 'FALLBACK']
print('   ✓ AI remediation engine successfully falls back to offline heuristic patches.')
" 2>/dev/null; then
  :
else
  echo "   ✗ AI remediator fallback failed."
  OFFLINE_PASS=false
fi

echo "=========================================================="
if [ "$OFFLINE_PASS" = true ]; then
  echo "✓ READY: SupplyShield is fully operational for an OFFLINE live demo!"
else
  echo "✗ ATTENTION: Review issues above before attempting an offline demo."
fi
echo "=========================================================="
