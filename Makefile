.PHONY: help install install-dev format lint typecheck test test-slow test-all test-cov conformance \
        css build publish tag github-release clean docker-up docker-down docker-logs \
        docker-release run version

# Project paths
SRC := src/authmcp_gateway
TESTS := tests
# Tests need the dev extras (the MCP SDK 2.x for tests/contract), which live in
# the project venv; the system pytest may carry an older SDK and fail to collect.
# PYTHONPATH: the venv's editable install may point at another checkout (git
# worktree), and the tests must run this checkout's code.
PYTEST := PYTHONPATH=src $(if $(wildcard venv/bin/pytest),venv/bin/pytest,pytest)
TESTS_UNIT := tests/unit
TESTS_INTEGRATION := tests/integration
CSS_IN := $(SRC)/static/input.css
CSS_OUT := $(SRC)/static/tailwind.css

# Extract version from pyproject.toml
VERSION := $(shell grep '^version' pyproject.toml | head -1 | sed 's/.*"\(.*\)".*/\1/')

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

## ----- Setup -----

install: ## Install package in editable mode
	pip install -e .

install-dev: ## Install package with dev dependencies
	pip install -e ".[dev]"

## ----- Code quality -----

format: ## Auto-format code (black + isort)
	black $(SRC) $(TESTS)
	isort $(SRC) $(TESTS)

lint: ## Run flake8 (critical errors only) + black/isort checks
	black --check $(SRC) $(TESTS)
	isort --check-only $(SRC) $(TESTS)
	flake8 $(SRC) $(TESTS) --select=E9,F63,F7,F82 --show-source

conformance: ## Official MCP conformance suite against this checkout (needs Docker)
	./scripts/conformance.sh

typecheck: ## Run mypy
	mypy $(SRC) --ignore-missing-imports

## ----- Tests -----
# Tests are split into:
#   - tests/unit/        — fast, no real SQLite init (run by `make test`)
#   - tests/integration/ — uses initialized_db / mcp_db fixtures (~4.5s setup
#                          per test on this NAS volume); run by `make test-slow`

test: ## Run unit tests only (fast, default for releases)
	$(PYTEST) $(TESTS_UNIT) -v

test-slow: ## Run integration tests only (heavy fixtures, slow on NAS)
	$(PYTEST) $(TESTS_INTEGRATION) -v

test-all: ## Run unit + integration (full suite)
	$(PYTEST) $(TESTS) -v

test-cov: ## Run full suite with coverage report
	$(PYTEST) $(TESTS) --cov=$(SRC) --cov-report=term-missing --cov-report=html

## ----- Build -----

css: ## Rebuild Tailwind CSS
	tailwindcss -i $(CSS_IN) -o $(CSS_OUT) --minify

build: css ## Build Python package (rebuilds CSS first)
	rm -rf dist/ build/
	python -m build --no-isolation

## ----- Release -----

publish: build ## Build and upload to PyPI (then run `make tag`)
	@echo "==> Publishing v$(VERSION) to PyPI..."
	twine upload dist/authmcp_gateway-$(VERSION)*
	@echo "==> Done. Run 'make tag' to push git tag v$(VERSION)."

tag: ## Create and push git tag for current version, then its GitHub Release
	@echo "==> Tagging v$(VERSION)..."
	@git rev-parse -q --verify "refs/tags/v$(VERSION)" >/dev/null || git tag "v$(VERSION)"
	@git push origin "v$(VERSION)"
	@$(MAKE) --no-print-directory github-release

github-release: ## Create the GitHub Release for current version from its CHANGELOG section
	@echo "==> GitHub Release v$(VERSION)..."
	@if gh release view "v$(VERSION)" >/dev/null 2>&1; then \
		echo "    Release v$(VERSION) already exists, skipping"; \
	else \
		notes=$$(mktemp); \
		awk -v v="$(VERSION)" 'index($$0, "## [" v "]") == 1 {f=1; next} /^## \[/ {f=0} f' CHANGELOG.md > "$$notes"; \
		if [ ! -s "$$notes" ]; then echo "    No CHANGELOG section for $(VERSION)"; rm -f "$$notes"; exit 1; fi; \
		gh release create "v$(VERSION)" --title "v$(VERSION)" --notes-file "$$notes" --verify-tag; \
		rc=$$?; rm -f "$$notes"; exit $$rc; \
	fi

version: ## Show current version
	@echo $(VERSION)

## ----- Run -----

run: ## Start gateway locally
	authmcp-gateway start

## ----- Docker -----

docker-up: ## Start docker compose stack (detached)
	docker-compose up -d

docker-down: ## Stop docker compose stack
	docker-compose down

docker-logs: ## Tail authmcp-gateway logs
	docker-compose logs -f authmcp-gateway

docker-release: ## Rebuild & restart container with current git commit (post-publish step)
	@COMMIT=$$(git rev-parse --short HEAD); \
	echo "==> Rebuilding container with GIT_COMMIT=$$COMMIT, version $(VERSION)..."; \
	GIT_COMMIT=$$COMMIT docker compose build; \
	GIT_COMMIT=$$COMMIT docker compose up -d

## ----- Cleanup -----

clean: ## Remove build artifacts and caches
	rm -rf dist/ build/ *.egg-info src/*.egg-info
	rm -rf .pytest_cache .mypy_cache htmlcov .coverage
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
