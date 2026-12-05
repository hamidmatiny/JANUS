# Lab benchmark harness (ADR-0016). BASE = the pinned OpenSSL 3.5.9 image for the host's
# native platform (per-platform digest from src/janus/lab/images.py).
# Two stages: the build tools (and any newer openssl-dev they pull in) stay in the builder;
# the harness runs inside the UNMODIFIED pinned image, against its own libcrypto.
ARG BASE
FROM ${BASE} AS build
RUN apk add --no-cache gcc musl-dev openssl-dev
COPY harness.c /src/harness.c
RUN gcc -O2 -Wall -Wextra -o /janus-bench /src/harness.c -lcrypto

FROM ${BASE}
COPY --from=build /janus-bench /usr/local/bin/janus-bench
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/janus-bench"]
