.DEFAULT_GOAL := help
.PHONY: help install lint format typecheck test ci benchmark metrics clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

install: ## Install dependencies (locked)
	uv sync --locked

lint: ## Ruff lint + format check
	uv run ruff check .
	uv run ruff format --check .

format: ## Auto-format and fix lint issues
	uv run ruff format .
	uv run ruff check --fix .

typecheck: ## mypy --strict on src/
	uv run mypy --strict src/

test: ## pytest with coverage gate (>= 85%)
	uv run pytest

ci: lint typecheck test ## Everything CI runs

benchmark: ## Score detectors on benchmarks/corpus -> benchmarks/results.json (+ README block)
	uv run python scripts/benchmark.py

metrics: ## Regenerate metrics/metrics.json from real runs
	uv run python scripts/metrics.py

clean: ## Remove caches and build output
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
