GO_TEST_FLAGS = -count=1

.PHONY: tidy lint

tidy: ## Sync go.mod / go.sum
	go mod tidy

lint: deadcode security vulncheck ## Run all quality gates

-include .central/common.mk
