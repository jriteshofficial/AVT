FROM rust:1.100-slim-trixie AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY data data
RUN cargo build --release --locked

FROM debian:trixie-slim
# ip and ping find devices; tzdata lets TZ set the local time
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iputils-ping tzdata && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home-dir /data avt && install -d -o avt -g avt -m 700 /data
COPY --from=build /build/target/release/avt /app/avt
COPY web /app/web
LABEL app=avt
USER avt
WORKDIR /data
ENV AVT_DB=/data/avt.db
VOLUME /data
EXPOSE 8080 5514/udp
ENTRYPOINT ["/app/avt", "--host", "0.0.0.0", "--no-browser"]
