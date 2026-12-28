FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS builder
WORKDIR /source
COPY build-local.sh ./
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    source_version=$(sh build-local.sh --source-version) && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential dpkg-dev && \
    DEBIAN_FRONTEND=noninteractive apt-get build-dep -y --no-install-recommends "thunar=$source_version" && \
    useradd -m openedr-builder && \
    install -d -o openedr-builder /build
COPY openedr-activation.patch ./
USER openedr-builder
RUN LC_ALL=C.UTF-8 DEB_BUILD_OPTIONS=parallel=2 sh build-local.sh /build

FROM scratch AS artifacts
COPY --from=builder /build/thunar-*/*.deb /packages/
COPY --from=builder /build/thunar-*/*.dsc /source/
COPY --from=builder /build/thunar-*/*.tar.* /source/
COPY --from=builder /build/thunar-*/*.changes /source/
