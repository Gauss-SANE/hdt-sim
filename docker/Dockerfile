# OPTIONAL reproducible image (NOT TESTED in the author's environment:
# it needs network access to build). WSL2 + README section 2 is the
# primary, tested path.
#
#   docker build -t hdt-sim -f docker/Dockerfile .
#   docker run --rm -v "$PWD/results:/hdt-sim/results" hdt-sim
#
FROM python:3.13-slim

ARG OQS_VERSION=0.14.0
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build libssl-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch ${OQS_VERSION} https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
    && cmake --build /tmp/liboqs/build && cmake --install /tmp/liboqs/build \
    && ldconfig && rm -rf /tmp/liboqs
ENV LD_LIBRARY_PATH=/usr/local/lib

WORKDIR /hdt-sim
COPY requirements.txt .
RUN pip install --no-cache-dir "cryptography>=50" matplotlib pytest \
    && pip install --no-cache-dir "liboqs-python==${OQS_VERSION%.*}.*"
COPY . .
CMD ["python", "experiments/run_all.py"]
