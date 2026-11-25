GO ?= go
PYTHON ?= python3
OUT ?= var/demo

.PHONY: build test bench demo

build:
	mkdir -p bin
	$(GO) build -trimpath -o bin/fairlink ./cmd/fairlink
	$(GO) build -trimpath -o bin/fairlink-probe ./cmd/fairlink-probe

test:
	$(GO) test -count=1 ./...

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./scheduler ./link

demo: build
	$(PYTHON) scripts/demo.py --out "$(OUT)"
