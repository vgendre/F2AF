# F2AF Reproducibility Container
#
# Provides: Python 3.10+ (Ubuntu 22.04), f2fs-tools, sleuthkit, util-linux, pytest
#
# Build: docker build -t f2af:latest .
# Run:   docker run --rm -it f2af:latest bash
#
# Note: loop-device and mount based experiments require --privileged.
# Read-only package tests do not require elevated privileges.

FROM ubuntu:22.04

LABEL maintainer="Vinod Gendre <vgendre.phd2024.cse@nitrr.ac.in>"
LABEL description="F2AF: Flash Filesystem Anti-Forensic and Forensic Examination Framework"
LABEL version="1.1.1"

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        coreutils \
        curl \
        f2fs-tools \
        git \
        jq \
        kmod \
        procps \
        python3 \
        python3-dev \
        python3-pip \
        python3-venv \
        sleuthkit \
        sudo \
        unzip \
        util-linux \
        zip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/f2af

COPY f2af/ ./f2af/
COPY experiments/ ./experiments/
COPY schemas/ ./schemas/
COPY scripts/ ./scripts/
COPY tests/ ./tests/
COPY pyproject.toml requirements.txt README.md REPRODUCIBILITY.md AUTHORS.md CITATION.cff LICENSE run.sh ./

RUN python3 -m pip install --no-cache-dir --upgrade pip \
    && python3 -m pip install --no-cache-dir -e ".[dev,stats]"

RUN HYPOTHESIS_STORAGE_DIRECTORY=/tmp/.hypothesis python3 -m pytest tests/unit -q --tb=short

CMD ["bash"]

# Usage examples:
#   docker run --rm f2af:latest pytest tests/unit -q
#   docker run --rm f2af:latest f2af --help
#   docker compose run --rm f2af-fullscale
#   docker run --rm --privileged -v "$PWD":/work -w /work f2af:latest bash scripts/docker_full_scale.sh
