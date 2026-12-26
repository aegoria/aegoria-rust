FROM rust:1-slim-bookworm AS build
WORKDIR /src
# dependencies first: they change rarely, so this layer is usually cached
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src benches && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && echo 'fn main() {}' > benches/pipeline_benchmark.rs && cargo build --release --locked
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 aegoria
COPY --from=build /src/target/release/aegoria-rust /usr/local/bin/
WORKDIR /app
COPY testdata ./testdata
# a private checkout has folders only its owner can open, and COPY keeps that
RUN chmod -R a+rX /app
USER aegoria
# inside a container loopback is unreachable from outside, publish the port on 127.0.0.1 instead.
# the api then needs AEGORIA_SERVICE_TOKEN, and says so when it is missing
ENV AEGORIA_HOST=0.0.0.0
EXPOSE 3000
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD curl -fsS http://127.0.0.1:3000/health || exit 1
CMD ["aegoria-rust"]
