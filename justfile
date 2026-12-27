set shell := ["bash", "-euo", "pipefail", "-c"]

default: check

# Format all Rust code
fmt:
    cargo fmt --all

# Check formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run clippy with warnings as errors
lint:
    cargo clippy --all-targets -- -D warnings

# Run all unit and integration tests
test:
    cargo test --all-targets

# Run full local CI suite
check: fmt-check lint test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Build optimized release binary
build:
    cargo build --release

# Build and install to ~/.local/bin
install: build
    mkdir -p "$HOME/.local/bin"
    cp target/release/tailscale-mcp-rust "$HOME/.local/bin/tailscale-mcp-rust"
    ls -lh "$HOME/.local/bin/tailscale-mcp-rust"

# Run stdio MCP JSON-RPC smoke test
smoke: build
    printf '%s\n%s\n%s\n' \
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}' \
      '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
      '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
      | TAILSCALE_API_KEY=tskey-api-smoke ./target/release/tailscale-mcp-rust --stdio

clean:
    cargo clean
