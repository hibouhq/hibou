# syntax=docker/dockerfile:1

# Slim runtime image: copies pre-built binaries from build context.
# Build binaries first with: make build-image-binaries (main) or make build-all (release)
# Build base image first with: make base-image
#
# Reproducible builds: pass --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)

ARG SOURCE_DATE_EPOCH=0
ARG TARGETARCH
ARG BASE_IMAGE=hibou-base:latest
ARG INCLUDE_EXTRA_CLI_BINARIES=false
# renovate: datasource=github-releases depName=mongodb/kingfisher extractVersion=^v(?<version>.+)$
ARG KINGFISHER_VERSION=2.22.0
# SHA-256 of the linux release archives for KINGFISHER_VERSION, verified against
# GitHub release asset digests.
ARG KINGFISHER_SHA256_AMD64=a2cbdddbff5d5e779ede609af477ddc517632f7cbc8dd9269b4bb4475f60e0f0
ARG KINGFISHER_SHA256_ARM64=a1f9fc8adeac15dfda9925f92335eba1844a74b7cf4200c07c4d758fd1284d66
# Fouine (ADR-066): static musl release binaries and the first-party rule
# pack from github.com/hibouhq/fouine. When INCLUDE_FOUINE=true every digest
# must be set or the build fails closed.
ARG INCLUDE_FOUINE=true
ARG FOUINE_VERSION=0.5.0
ARG FOUINE_SHA256_AMD64=4d3a9bd1044ac02ca488f51877af95df3f54449711ae4189af778e7adb0fc06a
ARG FOUINE_SHA256_ARM64=cea5e7dd843d62631ee56417ee3bd8a99790bfb8926792e2d6fd5faa3c94ce98
ARG FOUINE_RULES_SHA256=9ae6777313d2bea812f4e98d482aca0d7974cfeb122ad84c44810cb3fe25770d

# --- Runtime (Wolfi-based, reproducible, 0 CVE) ---
# Built from apko.yaml. CI publishes a multi-arch base image and passes BASE_IMAGE.
# Lock file (apko.lock.json) pins exact package versions for reproducibility.
# To update: apko lock apko.yaml.
FROM ${BASE_IMAGE} AS runtime

# Kingfisher ships as a static Apache-2.0 binary with zero external runtime
# dependencies (`readelf -l` / `PATH=""` verified, ADR-063). Pre-baking its
# Vectorscan rule database at image build time eliminates the ~11 s cold
# rule-compile hit on worker pods.
FROM alpine:3@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 AS kingfisher
ARG TARGETARCH
ARG KINGFISHER_VERSION
ARG KINGFISHER_SHA256_AMD64
ARG KINGFISHER_SHA256_ARM64
RUN set -eux; \
	apk add --no-cache curl; \
	case "${TARGETARCH}" in \
		amd64) arch=x64; sum="${KINGFISHER_SHA256_AMD64}" ;; \
		arm64) arch=arm64; sum="${KINGFISHER_SHA256_ARM64}" ;; \
		*) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
	esac; \
	asset="kingfisher-linux-${arch}.tgz"; \
	curl -fsSLO "https://github.com/mongodb/kingfisher/releases/download/v${KINGFISHER_VERSION}/${asset}"; \
	echo "${sum}  ${asset}" | sha256sum -c -; \
	tar -xzf "${asset}" -C /usr/local/bin kingfisher; \
	chmod 0555 /usr/local/bin/kingfisher; \
	/usr/local/bin/kingfisher --version; \
	mkdir -p /tmp/empty /var/cache/kingfisher; \
	KF_RULE_CACHE_DIR=/var/cache/kingfisher /usr/local/bin/kingfisher scan /tmp/empty --git-history none --no-validate --no-update-check || true; \
	chmod -R a+rX /var/cache/kingfisher

# Both Linux architectures are staged next to the server binary so
# GET /api/v1/bin/fouine/{os}/{arch} serves the same verified build the
# worker runs; /usr/local/bin/fouine is the native one.
FROM alpine:3@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 AS fouine
ARG TARGETARCH
ARG INCLUDE_FOUINE
ARG FOUINE_VERSION
ARG FOUINE_SHA256_AMD64
ARG FOUINE_SHA256_ARM64
ARG FOUINE_RULES_SHA256
RUN set -eux; \
	mkdir -p /out/bin /out/share/fouine /out/share/licenses/fouine; \
	if [ "${INCLUDE_FOUINE}" != 'true' ]; then exit 0; fi; \
	for v in "${FOUINE_SHA256_AMD64}" "${FOUINE_SHA256_ARM64}" "${FOUINE_RULES_SHA256}"; do \
		echo "$v" | grep -Eq '^[0-9a-f]{64}$' || { echo 'INCLUDE_FOUINE=true requires pinned FOUINE_*SHA256 digests' >&2; exit 1; }; \
	done; \
	apk add --no-cache curl; \
	base="https://github.com/hibouhq/fouine/releases/download/v${FOUINE_VERSION}"; \
	for pair in "amd64:${FOUINE_SHA256_AMD64}" "arm64:${FOUINE_SHA256_ARM64}"; do \
		goarch="${pair%%:*}"; sum="${pair#*:}"; \
		asset="fouine-linux-${goarch}"; \
		curl -fsSLO "${base}/${asset}"; \
		echo "${sum}  ${asset}" | sha256sum -c -; \
		install -m 0555 "${asset}" "/out/bin/fouine-linux-${goarch}"; \
	done; \
	install -m 0555 "/out/bin/fouine-linux-${TARGETARCH}" /out/bin/fouine; \
	/out/bin/fouine --version; \
	rules="fouine-rules-v${FOUINE_VERSION}.rpack"; \
	curl -fsSLO "${base}/${rules}"; \
	echo "${FOUINE_RULES_SHA256}  ${rules}" | sha256sum -c -; \
	install -m 0444 "${rules}" /out/share/fouine/fouine-rules.rpack; \
	curl -fsSLO "${base}/SHA256SUMS"; \
	for notice in LICENSE RULES_LICENSE THIRD_PARTY_NOTICES.md; do \
		curl -fsSLO "${base}/${notice}"; \
	done; \
	grep -E '  (LICENSE|RULES_LICENSE|THIRD_PARTY_NOTICES\.md)$' SHA256SUMS > /tmp/fouine-notices.sums; \
	[ "$(wc -l < /tmp/fouine-notices.sums)" -eq 3 ]; \
	sha256sum -c /tmp/fouine-notices.sums; \
	install -m 0444 LICENSE RULES_LICENSE THIRD_PARTY_NOTICES.md /out/share/licenses/fouine/

# Pinned to the multi-arch index digest; Renovate keeps the tag and digest current.
FROM busybox:stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 AS prep
ARG TARGETARCH

ARG INCLUDE_EXTRA_CLI_BINARIES
COPY dist/hibou-* /staged/
# Assemble exactly what ships in /usr/local/bin:
#   - hibou / hibou-server: this image's native (linux/$TARGETARCH) binary + entrypoint alias
#   - hibou-<os>-<arch>: every release CLI binary, served by GET /api/v1/bin/{os}/{arch}
#     so clients (e.g. the hibou-upload CI action) can self-download a version-matched CLI.
RUN set -eux; \
	mkdir -p /out; \
	for f in hibou-linux-amd64 hibou-linux-arm64; do \
		install -m 0555 "/staged/$f" "/out/$f"; \
	done; \
	if [ "${INCLUDE_EXTRA_CLI_BINARIES}" = 'true' ]; then \
		for f in hibou-darwin-arm64 hibou-windows-amd64.exe hibou-windows-arm64.exe; do \
			install -m 0555 "/staged/$f" "/out/$f"; \
		done; \
	fi; \
	install -m 0555 "/staged/hibou-linux-${TARGETARCH}" /out/hibou; \
	ln -sf hibou /out/hibou-server

FROM runtime

LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=prep /out/ /usr/local/bin/
COPY --from=kingfisher /usr/local/bin/kingfisher /usr/local/bin/kingfisher
COPY --from=kingfisher /var/cache/kingfisher /var/cache/kingfisher
COPY --from=fouine /out/bin/ /usr/local/bin/
COPY --from=fouine /out/share/fouine/ /usr/local/share/fouine/
COPY --from=fouine /out/share/licenses/fouine/ /usr/local/share/licenses/fouine/
COPY --chmod=0444 LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/licenses/hibou/
ENV KF_RULE_CACHE_DIR=/var/cache/kingfisher

USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hibou-server"]
CMD ["serve"]
