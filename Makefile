GO_TEST_FLAGS = -count=1

.PHONY: test-coverage tidy lint

test-coverage: ## Run tests and emit coverage.out + coverage.html
	go test -count=1 -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out | tail -1
	go tool cover -html=coverage.out -o coverage.html
	@echo "HTML report: coverage.html"

tidy: ## Sync go.mod / go.sum
	go mod tidy

lint: deadcode security vulncheck ## Run all quality gates

-include .central/common.mk
