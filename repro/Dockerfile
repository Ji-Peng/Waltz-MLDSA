# Clean, reproducible build and evaluation environment for the two-party
# ML-DSA signing artifact.
#
# Build from the repository root:
#   docker build -f repro/Dockerfile -t waltz .
#
# Optional LaTeX support (adds TeX Live packages for in-container PDF
# compilation of results/paper-results.tex; omitted by default to keep the
# image compact):
#   docker build -f repro/Dockerfile --build-arg INSTALL_TEX=1 -t waltz .
#
# Without TeX Live (INSTALL_TEX=0), repro/run_all.sh and repro/gen_tables.py
# still emit results/tex/*.tex, results/tex/*.dat, and
# results/paper-results.tex. Compile results/paper-results.tex on any machine
# with TeX Live (e.g. pdflatex -synctex=1 paper-results.tex) or rebuild the
# image with --build-arg INSTALL_TEX=1.

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ARG DEBIAN_FRONTEND=noninteractive
ARG INSTALL_TEX=0

# Pinned emp-tool and emp-ot source archives (matching cmake/emp.cmake),
# pre-fetched and SHA-256 verified during image build so container runs
# require no network access.
ARG EMP_TOOL_COMMIT=951a17c1b7362497909619d6a209d94dfeaff70f
ARG EMP_TOOL_SHA256=c0bfe282afd4b2d89d65f0de037d03ba9ee1eeca12699aca73fe881f542593d3
ARG EMP_OT_COMMIT=9a370029f8fe523ed586dc58aeac854eba9d89ac
ARG EMP_OT_SHA256=4c846bab88535f9eaedb84ed28e368a494a757249be9de4955e605bcebf8ce10

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cadical \
        cmake \
        git \
        libssl-dev \
        pkg-config \
        python3 \
        time \
        util-linux \
    && if [ "${INSTALL_TEX}" = "1" ]; then \
        apt-get install -y --no-install-recommends \
            latexmk \
            texlive-latex-base \
            texlive-latex-recommended \
            texlive-latex-extra \
            texlive-pictures; \
    fi \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    mkdir -p /opt/tpc-deps/emp-tool /opt/tpc-deps/emp-ot; \
    python3 -c "import urllib.request; \
urllib.request.urlretrieve('https://github.com/emp-toolkit/emp-tool/archive/${EMP_TOOL_COMMIT}.tar.gz', '/opt/tpc-deps/emp-tool.tar.gz'); \
urllib.request.urlretrieve('https://github.com/emp-toolkit/emp-ot/archive/${EMP_OT_COMMIT}.tar.gz', '/opt/tpc-deps/emp-ot.tar.gz')"; \
    printf '%s  %s\n' \
        "${EMP_TOOL_SHA256}" "/opt/tpc-deps/emp-tool.tar.gz" \
        "${EMP_OT_SHA256}" "/opt/tpc-deps/emp-ot.tar.gz" \
        | sha256sum -c -; \
    tar -xzf /opt/tpc-deps/emp-tool.tar.gz -C /opt/tpc-deps/emp-tool --strip-components=1; \
    tar -xzf /opt/tpc-deps/emp-ot.tar.gz -C /opt/tpc-deps/emp-ot --strip-components=1; \
    rm -f /opt/tpc-deps/emp-tool.tar.gz /opt/tpc-deps/emp-ot.tar.gz

ENV TPC_EMP_TOOL_SOURCE_DIR=/opt/tpc-deps/emp-tool \
    TPC_EMP_OT_SOURCE_DIR=/opt/tpc-deps/emp-ot

WORKDIR /artifact
COPY . /artifact

CMD ["bash", "-c", "awk '/^## Quick Start/{p=1} p && /^## / && !/^## Quick Start/{exit} p{print}' /artifact/README.md"]
