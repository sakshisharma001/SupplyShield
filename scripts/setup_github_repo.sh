#!/usr/bin/env bash
# ==============================================================================
# SupplyShield - GitHub Repository Configuration Script
# ==============================================================================
# Usage:
#   bash scripts/setup_github_repo.sh
#
# Prerequisites:
#   - GitHub CLI (`gh`) installed: https://cli.github.com/
#   - Authenticated with: gh auth login
# ==============================================================================

set -euo pipefail

REPO_DESCRIPTION="Supply-chain malware scanner combining Python AST static analysis, dynamic sandbox detonation, and MITRE ATT&CK risk scoring."
TOPICS=(
  "security"
  "supply-chain-security"
  "malware-analysis"
  "fastapi"
  "devsecops"
  "python"
  "ast"
  "sandbox"
  "mitre-attack"
)

echo "=========================================================="
echo " SupplyShield - GitHub Repo Metadata Setup"
echo "=========================================================="

if ! command -v gh &> /dev/null; then
  echo "Error: 'gh' (GitHub CLI) is not installed."
  echo "Please install it from https://cli.github.com/ and run 'gh auth login'."
  exit 1
fi

if ! gh auth status &> /dev/null; then
  echo "Error: 'gh' is not authenticated. Please run 'gh auth login' first."
  exit 1
fi

echo "Target Repository: $(gh repo view --json nameWithOwner -q .nameWithOwner)"
echo "Description: $REPO_DESCRIPTION"
echo "Topics: ${TOPICS[*]}"
echo "----------------------------------------------------------"
read -rp "Apply these settings to the remote repository? (y/N): " CONFIRM

if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
  TOPIC_FLAGS=()
  for topic in "${TOPICS[@]}"; do
    TOPIC_FLAGS+=(--add-topic "$topic")
  done

  echo "Updating repository description and topics..."
  gh repo edit --description "$REPO_DESCRIPTION" "${TOPIC_FLAGS[@]}"
  echo "✓ Successfully updated GitHub repository description and topics!"
else
  echo "Aborted by user. No remote changes were made."
fi
