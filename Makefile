.PHONY: fmt vet test build smoke

fmt:
	cd apps/verifier && gofmt -l .

vet:
	cd apps/verifier && go vet ./...

test:
	cd apps/verifier && go test -race -v -cover ./...

build:
	cd apps/verifier && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/dcv ./cmd/dcv

smoke:
	cd apps/verifier && go run ./cmd/dcv verify -plan testdata/safe_plan.json -format markdown
