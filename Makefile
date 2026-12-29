.PHONY: all fmt tidy build run clean test
.PHONY: rust-build rust-test rust-run rust-clean rust-fmt
.PHONY: all-build all-test all-clean interop

# Default: build both
all: fmt tidy rust-fmt

# ============== Go Targets ==============

fmt:
	cd clients/golang && go fmt ./...

tidy:
	cd clients/golang && go mod tidy

build:
	cd clients/golang && go build -o bin/dice52 cmd/dice52/main.go

run:
	cd clients/golang && ./bin/dice52

clean:
	rm -f clients/golang/bin/dice52

test:
	cd clients/golang && go test ./...

# ============== Rust Targets ==============

rust-fmt:
	cd clients/rust && cargo fmt

rust-build:
	cd clients/rust && cargo build --release

rust-test:
	cd clients/rust && cargo test

rust-run:
	cd clients/rust && cargo run --bin dice52-demo

rust-clean:
	cd clients/rust && cargo clean

rust-bench:
	cd clients/rust && cargo bench

rust-doc:
	cd clients/rust && cargo doc --open

# ============== Combined Targets ==============

all-build: build rust-build

all-test: test rust-test

all-clean: clean rust-clean

# ============== Interoperability ==============

# Runs a whole session between every pair of clients (see interop/run.py).
# Needs the Python client installed in its .venv (make -C clients/python3)
# and Maven for the Java client.
interop:
	cd clients/golang && go build -o bin/dice52-interop ./cmd/interop
	cd clients/rust && cargo build --release --bin dice52-interop
	cd clients/java && mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
	python3 interop/run.py \
		go=clients/golang/bin/dice52-interop \
		rust=clients/rust/target/release/dice52-interop \
		python="env PYTHONPATH=clients/python3 clients/python3/.venv/bin/python -m dice52.interop" \
		java="java -cp clients/java/target/classes:$$(cat clients/java/target/classpath.txt) io.dice52.Interop"
