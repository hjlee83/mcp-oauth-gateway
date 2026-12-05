FROM rust:1.99.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# The builder and this runtime are both Debian 12, so they share one glibc.
FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=build /src/target/release/mcp-gateway /app/mcp-gateway
COPY routes.toml /app/routes.toml
EXPOSE 8080
ENTRYPOINT ["/app/mcp-gateway"]
