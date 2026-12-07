.PHONY: test linux e2e clean

# Unit tests on this machine.
test:
	cargo test

# The static Linux binary (x86_64, musl): target/linux/release/godeye-agent. Built in rust:alpine, so only Docker is needed.
linux:
	docker run --rm -v "$(CURDIR)":/src -w /src -v godeye-agent-cargo:/usr/local/cargo/registry \
		-e CARGO_TARGET_DIR=/src/target/linux rust:1-alpine \
		sh -c 'apk add --no-cache musl-dev >/dev/null && cargo build --release'
	@ls -la target/linux/release/godeye-agent

# The Linux binary against a real GodEye (GODEYE_DIR, default ../godeye), installed in a bare ubuntu:24.04 container.
e2e: linux
	python3 tests/e2e.py

clean:
	cargo clean
