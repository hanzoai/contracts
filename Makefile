# hanzoai/contracts: Hanzo-network contract instantiations (Foundry, solc 0.8.31, cancun)
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

REPO    ?= hanzoai/contracts
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BRANCH  ?= $(shell git rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)
ABIS    := HanzoRegistry GenesisClaim AIFaucet PouiSettlement EvoEpochRegistry

.PHONY: help install build test fmt fmt-check genesis abi clean status

help: ## Show available targets
	@awk 'BEGIN {FS = ":[^#]*## "} /^[a-zA-Z0-9_.-]+:[^#]*## / {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## Fetch submodules (not recursive: lib/standard's nested ones are unused)
	git submodule update --init

build: ## Compile with Foundry
	forge build

test: ## Run the Foundry tests
	forge test

fmt: ## Format Solidity
	forge fmt

fmt-check: ## Fail if Solidity is unformatted
	forge fmt --check

genesis: ## Regenerate deployments/hanzo-genesis-state-<chainId>.json (era 0 start 2026-09-19T00:00:00Z)
	forge script script/HanzoGenesis.s.sol --sig 'run(uint64,uint64,uint64,address,bytes32[5])' <genesisStart> <genesisTimestamp> <chainId> <signer|0> '[<5 key hashes>]'

abi: build ## Extract ABIs into abi/ for the npm package
	@mkdir -p abi
	@for c in $(ABIS); do forge inspect $$c abi --json > abi/$$c.json; done

clean: ## Remove build artifacts
	forge clean
	rm -rf abi

status: ## Branch, version, working tree
	@echo "Repo: $(REPO) | Branch: $(BRANCH) | Version: $(VERSION)"
	@git status -sb
