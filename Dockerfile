FROM rust:1.90-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY examples ./examples
RUN cargo build --locked --release

FROM debian:trixie-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates gpg gpg-agent gpgv liblzma5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 991 pacfilter \
    && useradd --system --uid 991 --gid 991 --home-dir /var/lib/pacfilter pacfilter \
    && install -d /etc/pacfilter \
    && install -d -o pacfilter -g pacfilter -m 0750 /var/lib/pacfilter
COPY --from=build /src/target/release/pacfilter /usr/bin/pacfilter
COPY examples/config.toml /etc/pacfilter/config.toml
RUN sed -i 's/127\.0\.0\.1:8080/0.0.0.0:8080/' /etc/pacfilter/config.toml
USER 991:991
EXPOSE 8080
VOLUME ["/var/lib/pacfilter"]
ENTRYPOINT ["/usr/bin/pacfilter"]
CMD ["serve"]
