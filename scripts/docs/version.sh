#!/usr/bin/env bash
# Decides which docs version a run publishes and writes `version`,
# `is_latest`, `docs_release`, and `checkout_ref` to $GITHUB_OUTPUT.
#   tag vX.Y.Z[-pre]      -> vX.Y (and "stable" is refreshed)
#   manual release tag    -> vX.Y + checkout_ref=tag + docs_release=tag
#   manual version (vX.Y) -> vX.Y (and "stable" is refreshed)
#   otherwise             -> latest
# Inputs (env): REF_TYPE (optional), REF_NAME (required for a tag),
# INPUT_VERSION (optional), GITHUB_OUTPUT.
set -euo pipefail

: "${GITHUB_OUTPUT:?set GITHUB_OUTPUT to the workflow output file}"

docs_release=""
checkout_ref=""
input_version="${INPUT_VERSION:-}"

if [[ "${REF_TYPE:-}" == "tag" ]]; then
  ref_name="${REF_NAME:?set REF_NAME to the tag being published}"
  if [[ ! "${ref_name}" =~ ^v[0-9]+\.[0-9]+ ]]; then
    echo "::error::Unexpected tag name: ${ref_name}"
    exit 1
  fi
  version="$(echo "${ref_name}" | sed -E 's/^(v[0-9]+\.[0-9]+).*/\1/')"
  docs_release="${ref_name}"
  is_latest=false
elif [[ -n "${input_version}" && "${input_version}" != "latest" ]]; then
  # Allow semver minor/full/prerelease tags (e.g. v0.1, v0.1.0, v0.1.0-alpha.133).
  if [[ ! "${input_version}" =~ ^v?[0-9]+\.[0-9]+(\.[0-9]+([+-][0-9A-Za-z.-]+)?)?$ ]]; then
    echo "::error::Invalid version format: ${input_version}"
    exit 1
  fi
  version="$(echo "${input_version}" | sed -E 's/^v?([0-9]+\.[0-9]+).*/v\1/')"
  docs_release="${input_version}"
  is_latest=false
  if git rev-parse -q --verify "refs/tags/${input_version}" >/dev/null 2>&1; then
    checkout_ref="${input_version}"
  fi
else
  version=latest
  is_latest=true
fi

echo "version=${version}" >> "${GITHUB_OUTPUT}"
echo "is_latest=${is_latest}" >> "${GITHUB_OUTPUT}"
echo "docs_release=${docs_release}" >> "${GITHUB_OUTPUT}"
echo "checkout_ref=${checkout_ref}" >> "${GITHUB_OUTPUT}"
