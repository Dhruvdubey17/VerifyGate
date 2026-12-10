# The VerifyGate server image: llama-server built from a pinned llama.cpp tarball, and the pinned
# model. BASE is the Gramine 1.9 image on linux/amd64 and plain Ubuntu 24.04 on linux/arm64 (dev).
# Built by `verifygate image build`, which passes every ARG and the `models` build context.
ARG BASE

FROM ${BASE} AS base
# Every package comes from one fixed snapshot of the Ubuntu archive, so each build installs the same
# versions. The snapshot is served over https only, and plain Ubuntu has no CA bundle, so that one
# package comes first from the base image's own sources (the Gramine image already has it). The
# snapshot answers some requests with 502 or 503, so apt retries each file 20 times with backoff.
RUN echo 'Acquire::Retries "20";' > /etc/apt/apt.conf.d/80retries \
 && if [ ! -e /etc/ssl/certs/ca-certificates.crt ]; then \
      apt-get update && apt-get install -y --no-install-recommends ca-certificates; \
    fi \
 && rm -f /etc/apt/sources.list.d/* \
 && for suite in noble noble-updates noble-security; do \
      echo "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/20261208T000000Z $suite main"; \
    done > /etc/apt/sources.list \
 && apt-get update --error-on=any

FROM base AS build
ARG TARGETARCH
ARG LLAMA_CPP_TAG
ARG LLAMA_CPP_SHA256
ARG SOURCE_DATE_EPOCH
RUN apt-get install -y --no-install-recommends \
      build-essential cmake libssl-dev ca-certificates curl
# An empty or wrong LLAMA_CPP_SHA256 fails the check, so the build stops before compiling anything.
RUN curl --fail --location --retry 3 --no-progress-meter -o /llama.tar.gz \
      "https://github.com/ggml-org/llama.cpp/archive/refs/tags/${LLAMA_CPP_TAG}.tar.gz" \
 && echo "${LLAMA_CPP_SHA256}  /llama.tar.gz" | sha256sum --check --strict \
 && mkdir /src \
 && tar -xzf /llama.tar.gz -C /src --strip-components=1
WORKDIR /src
# GGML_NATIVE=OFF so the build machine's CPU never changes the binary. LLAMA_USE_PREBUILT_UI=OFF
# because it downloads the newest web UI at build time; the server runs with --no-webui anyway.
# -j 2 because the compiler segfaulted twice at -j 4 under qemu. The job count leaves the binary
# as it is.
RUN if [ "$TARGETARCH" = amd64 ]; then \
      X86="-DGGML_AVX=ON -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON"; \
    fi \
 && cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF \
      -DLLAMA_OPENSSL=ON -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
      -DLLAMA_USE_PREBUILT_UI=OFF $X86 \
      -DCMAKE_C_FLAGS=-ffile-prefix-map=/src=. -DCMAKE_CXX_FLAGS=-ffile-prefix-map=/src=. \
 && cmake --build build --target llama-server -j 2 \
 && strip build/bin/llama-server

FROM base
# ghcr links the package to this repo by this label, which lets the release workflow's token push it.
LABEL org.opencontainers.image.source=https://github.com/Dhruvdubey17/VerifyGate
ARG MODEL_FILE
RUN apt-get install -y --no-install-recommends libssl3t64 libgomp1 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/bin/llama-server /usr/local/bin/llama-server
COPY --from=models ${MODEL_FILE} /models/model.gguf
# The dev server's launch. In SGX mode the Gramine manifest fixes the same arguments.
ENTRYPOINT ["/usr/local/bin/llama-server"]
CMD ["--host", "0.0.0.0", "--port", "8443", "--ssl-cert-file", "/tmp/crt.pem", \
     "--ssl-key-file", "/tmp/key.pem", "-m", "/models/model.gguf", "--no-webui", \
     "-c", "4096", "-t", "4"]
