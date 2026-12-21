# Image the reader agent runs in: one agent CLI, git, curl and harness-proxy, nothing else, since the agent
# has a shell while it reads a report that may be hostile.
#   docker build --target claude -t tamis-agent:claude docker/agent
#   docker build --target codex -t tamis-agent:codex docker/agent

# Each release tag sits beside the digest of its asset, as in scrutineer's Dockerfile.runner, so a version
# bump updates both and a mismatch fails sha256sum below.
ARG CLAUDE_AMD64_LOCK=v2.1.346@sha256:60f9a09285b5e4cc8dad9c9851a59ddd9d51012f6cb5b6fa0e2584fc29f1ad6e
ARG CLAUDE_ARM64_LOCK=v2.1.346@sha256:e586b14e6a44af84be0b100b4409324c37e8e4064c94e9c00757725e0c850373
ARG CODEX_AMD64_LOCK=rust-v0.177.4@sha256:5723c51c71532ed4b14f842a1378b1662ec893164613f639aa61a6bdb13248e9
ARG CODEX_ARM64_LOCK=rust-v0.177.4@sha256:708fa553af00bb0ced3695b4d461517a27274aa95bb0d4431061e71f962c0f94
ARG HARNESS_VERSION=v0.1.22

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS proxy
ARG HARNESS_VERSION
WORKDIR /build
# The egress proxy runs beside every untrusted agent container.
RUN go mod init tamis-agent-proxy \
 && go mod edit -require=github.com/alpha-omega-security/harness@${HARNESS_VERSION} \
 && GOBIN=/out CGO_ENABLED=0 go install -mod=mod -trimpath github.com/alpha-omega-security/harness/cmd/harness-proxy

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS base
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git ripgrep libstdc++6 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -ms /bin/bash agent
COPY --from=proxy /out/harness-proxy /usr/local/bin/harness-proxy

FROM base AS claude
ARG TARGETARCH
ARG CLAUDE_AMD64_LOCK
ARG CLAUDE_ARM64_LOCK
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) arch=x64;   lock="${CLAUDE_AMD64_LOCK}" ;; \
      arm64) arch=arm64; lock="${CLAUDE_ARM64_LOCK}" ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/claude.tgz "https://github.com/anthropics/claude-code/releases/download/${lock%@*}/claude-linux-${arch}.tar.gz"; \
    echo "${lock#*@sha256:}  /tmp/claude.tgz" | sha256sum -c -; \
    tar -xzf /tmp/claude.tgz -C /usr/local/bin claude; \
    rm /tmp/claude.tgz; \
    claude --version
USER agent

FROM base AS codex
ARG TARGETARCH
ARG CODEX_AMD64_LOCK
ARG CODEX_ARM64_LOCK
# The package archive installs the CLI with its version-matched code-mode host.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) triple=x86_64-unknown-linux-musl;  lock="${CODEX_AMD64_LOCK}" ;; \
      arm64) triple=aarch64-unknown-linux-musl; lock="${CODEX_ARM64_LOCK}" ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/codex.tgz "https://github.com/openai/codex/releases/download/${lock%@*}/codex-package-${triple}.tar.gz"; \
    echo "${lock#*@sha256:}  /tmp/codex.tgz" | sha256sum -c -; \
    tar -xzf /tmp/codex.tgz -C /tmp bin/codex bin/codex-code-mode-host; \
    install -m 0755 /tmp/bin/codex /tmp/bin/codex-code-mode-host /usr/local/bin/; \
    rm -rf /tmp/codex.tgz /tmp/bin; \
    codex --version
USER agent
