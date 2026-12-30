.PHONY: test package ui-build lab check
test:
	go test ./...
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet -tags production ./...
ui-build:
	npm --prefix ui ci
	npm --prefix ui run build
	mkdir -p bin
lab: ui-build
	install -m 755 scripts/pilot.py bin/winlock-pilot
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/winlock-console ./cmd/dashboard
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/winlock-receiver ./cmd/receiver
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/winlock-fixture ./cmd/fixture
	go run ./cmd/lab
check: lab test
	python3 -B scripts/test_pilot.py
	./bin/winlock-fixture -response-demo
	node ui/check.cjs
	node ui/bridge-check.cjs
	node ui/desktop-check.cjs
	node ui/desktop-layout.cjs
	node ui/center-check.cjs
	node ui/policy-check.cjs
	node ui/response-check.cjs
	node ui/shadow-check.cjs
	node ui/arm-check.cjs
	node ui/admin-check.cjs
	node ui/manage-check.cjs
	node ui/inbox-check.cjs
	node ui/watch-check.cjs
	node ui/membership-check.cjs
	node ui/fleet-check.cjs
package: lab test
	git ls-files --cached --others --exclude-standard -z -- VERSION scripts Makefile go.mod go.sum README.md policy.json install.cmd canary.txt .github cmd docs internal ui | sort -z | xargs -0 sha256sum > bin/SOURCE.sha256
	sha256sum bin/SOURCE.sha256 > bin/REVISION
	python3 scripts/release.py
