OPENBAO_VERSION ?= 2.7.4
OS := $(shell uname -s | tr '[:upper:]' '[:lower:]')
ARCH := $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BAO_BIN := .bin/bao

.PHONY: build test fetch-bao dev-bao ios-test clean

build:
	go build -o scrt ./cmd/scrt

# Downloads the official stock OpenBao binary into .bin/bao for local testing/dev
# (upgrading OpenBao is as simple as `make fetch-bao OPENBAO_VERSION=2.x.y`).
fetch-bao:
	@mkdir -p .bin
	@echo "Downloading OpenBao v$(OPENBAO_VERSION) ($(OS)_$(ARCH))..."
	@curl -fsSL "https://github.com/openbao/openbao/releases/download/v$(OPENBAO_VERSION)/openbao_$(OPENBAO_VERSION)_$(OS)_$(ARCH).tar.gz" \
		| tar -xz -C .bin bao
	@chmod +x $(BAO_BIN)
	@$(BAO_BIN) version

dev-bao:
	@test -x $(BAO_BIN) || $(MAKE) fetch-bao
	$(BAO_BIN) server -dev -dev-root-token-id=dev-root-token -dev-listen-address=127.0.0.1:8200

test:
	go test -v -race ./...

ios-test:
	@SIM_ID=$$(xcrun simctl list devices available -j | jq -r '.devices | to_entries[] | select(.key | contains("iOS")) | .value[] | select(.name | contains("iPhone")) | .udid' | head -n 1); \
	xcodebuild -project apple/Scrt.xcodeproj -scheme Scrt -destination "platform=iOS Simulator,id=$$SIM_ID" test

clean:
	rm -rf scrt .bin coverage.out apple/DerivedData
