#!/usr/bin/env bash
# Builds the docs site into docs/dist (for DOCS_VERSION) and, when deploying
# a release (IS_LATEST=false), also builds docs/dist-stable with DOCS_BASE=/stable
# so /stable/ links and asset URLs resolve cleanly.
# Inputs (env): DOCS_VERSION, DOCS_RELEASE (optional), IS_LATEST (optional).
set -euo pipefail

: "${DOCS_VERSION:?set DOCS_VERSION to the docs version to build}"

cd docs
npm ci
DOCS_BASE="/${DOCS_VERSION}" \
PUBLIC_DOCS_VERSION="${DOCS_VERSION}" \
DOCS_RELEASE="${DOCS_RELEASE:-${DOCS_VERSION}}" \
npm run build

if [[ "${IS_LATEST:-true}" == "false" ]]; then
  rm -rf dist-stable
  DOCS_BASE="/stable" \
  PUBLIC_DOCS_VERSION="stable" \
  DOCS_RELEASE="${DOCS_RELEASE:-${DOCS_VERSION}}" \
  npm run build
  mv dist dist-stable

  # Restore docs/dist for DOCS_VERSION when assembling _site/$VERSION.
  DOCS_BASE="/${DOCS_VERSION}" \
  PUBLIC_DOCS_VERSION="${DOCS_VERSION}" \
  DOCS_RELEASE="${DOCS_RELEASE:-${DOCS_VERSION}}" \
  npm run build
fi
