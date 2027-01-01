# Contributor container for tunlion: the Rust workspace, the Vite/React
# frontend, and the Python proofs. See docs/contributing/devcontainer.md.
FROM mcr.microsoft.com/devcontainers/base:noble

# The repo has no rust-toolchain.toml: CI builds with the current stable
# (dtolnay/rust-toolchain@stable). This pin is the stable release CI used when
# the container was last verified; bump it when stable moves.
ARG RUST_VERSION=1.100.1
ARG NODE_VERSION=22.23.5
# Chromium's shared libraries for Playwright browser gates add a few hundred MB,
# so they are opt-in. Rebuild with INSTALL_PLAYWRIGHT_DEPS=true to include them.
ARG INSTALL_PLAYWRIGHT_DEPS=false

# mold and clang are the linker CI uses (.github/actions/gate-suite). The cli
# needs only a C compiler for ring; no OpenSSL or libfuse headers.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential clang mold pkg-config \
      python3 python3-pip python3-venv \
      xz-utils \
 && rm -rf /var/lib/apt/lists/*

# The proofs' one third-party import; proof.yml installs the same bound.
# Ubuntu's python3-cryptography is older than 42.
RUN pip install --break-system-packages --no-cache-dir "cryptography>=42"

# Node from the official tarball, checked against the release's SHASUMS256.
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=x64 ;; arm64) arch=arm64 ;; *) echo "unsupported arch" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    tarball="node-v${NODE_VERSION}-linux-${arch}.tar.xz"; \
    cd /tmp; \
    curl -fsSLO "$base/$tarball"; \
    curl -fsSL "$base/SHASUMS256.txt" | grep " $tarball\$" | sha256sum -c -; \
    tar -xJf "$tarball" -C /usr/local --strip-components=1 --no-same-owner; \
    rm "$tarball"; \
    node --version

RUN if [ "$INSTALL_PLAYWRIGHT_DEPS" = true ]; then \
      npx --yes playwright@1.63.0 install-deps chromium && rm -rf /var/lib/apt/lists/*; \
    fi

# Rust lives in the container user's home. On Linux hosts the devcontainer CLI
# remaps vscode's UID to the host user's and chowns the home directory, so
# anything owned by vscode outside home would become unwritable.
USER vscode
ENV RUSTUP_HOME=/home/vscode/.rustup \
    CARGO_HOME=/home/vscode/.cargo \
    PATH=/home/vscode/.cargo/bin:$PATH
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path \
      --profile minimal --default-toolchain "$RUST_VERSION" \
      --component rustfmt,clippy \
 && rustc --version \
 && mkdir /home/vscode/cargo-target

# Same link setup as CI. CARGO_TARGET_DIR is a named volume (devcontainer.json),
# so build output survives container rebuilds. The directory exists in the
# image under home, so Docker seeds the empty volume with vscode's ownership.
ENV RUSTFLAGS="-Clinker=clang -Clink-arg=-fuse-ld=mold" \
    CARGO_TARGET_DIR=/home/vscode/cargo-target
USER root
