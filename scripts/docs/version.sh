#!/usr/bin/env bash
# Decides which docs version a run publishes and writes `version`,
# `is_latest`, `docs_release`, and `checkout_ref` to $GITHUB_OUTPUT.
#   tag vX.Y.Z[-pre]      -> vX.Y (and "stable" is refreshed)
#   manual release tag    -> vX.Y + checkout_ref=tag + docs_release=tag
#   manual version (vX.Y) -> vX.Y (and "stable" is refreshed)
#   otherwise             -> latest
# Inputs (env): REF_TYPE, REF_NAME, INPUT_VERSION.
set -euo pipefail

docs_release=""
checkout_ref=""

if [[ "${REF_TYPE:-}" == "tag" ]]; then
  if [[ ! "${REF_NAME}" =~ ^v[0-9]+\.[0-9]+ ]]; then
    echo "::error::Unexpected tag name: ${REF_NAME}"
    exit 1
  fi
  version="$(echo "${REF_NAME}" | sed -E 's/^(v[0-9]+\.[0-9]+).*/\1/')"
  docs_release="${REF_NAME}"
  is_latest=false
elif [[ -n "${INPUT_VERSION:-}" && "${INPUT_VERSION}" != "latest" ]]; then
  # Allow semver minor/full/prerelease tags (e.g. v0.1, v0.1.0, v0.1.0-alpha.133).
  if [[ ! "${INPUT_VERSION}" =~ ^v?[0-9]+\.[0-9]+(\.[0-9]+([+-][0-9A-Za-z.-]+)?)?$ ]]; then
    echo "::error::Invalid version format: ${INPUT_VERSION}"
    exit 1
  fi
  version="$(echo "${INPUT_VERSION}" | sed -E 's/^v?([0-9]+\.[0-9]+).*/v\1/')"
  docs_release="${INPUT_VERSION}"
  is_latest=false
  if git rev-parse -q --verify "refs/tags/${INPUT_VERSION}" >/dev/null 2>&1; then
    checkout_ref="${INPUT_VERSION}"
  fi
else
  version=latest
  is_latest=true
fi

echo "version=${version}" >> "${GITHUB_OUTPUT}"
echo "is_latest=${is_latest}" >> "${GITHUB_OUTPUT}"
echo "docs_release=${docs_release}" >> "${GITHUB_OUTPUT}"
echo "checkout_ref=${checkout_ref}" >> "${GITHUB_OUTPUT}"
