.DEFAULT_GOAL := help
.PHONY: help install lint format typecheck test ci binaries binaries-manifest benchmark holdout holdout-v2 holdout-v2-fetch holdout-v2-sample holdout-v3 holdout-v3-fetch holdout-v3-sample lab-bench screenshots image mutation metrics clean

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

BENCH_IMAGE := janus-bench-build:local
BENCH_OUT := build/bench-out
DOCKER_BUILD_RUN = docker build --platform linux/amd64 -q -t $(BENCH_IMAGE) benchmarks/binaries >/dev/null && \
	rm -rf $(BENCH_OUT) && mkdir -p $(BENCH_OUT) && \
	docker run --rm --platform linux/amd64 --network none \
	  -v "$(CURDIR)/benchmarks/binaries:/src:ro" -v "$(CURDIR)/$(BENCH_OUT):/out" \
	  $(BENCH_IMAGE) sh /src/build.sh >/dev/null

binaries: ## Build benchmark binaries/firmware reproducibly (Docker) and verify the SHA-256 manifest
	$(DOCKER_BUILD_RUN)
	cd $(BENCH_OUT) && shasum -a 256 -c ../../benchmarks/binaries/manifest.sha256
	mkdir -p benchmarks/corpus/bin-dev/artifacts benchmarks/holdout/bin-holdout/artifacts
	cp $(BENCH_OUT)/dev/* benchmarks/corpus/bin-dev/artifacts/
	cp $(BENCH_OUT)/holdout/* benchmarks/holdout/bin-holdout/artifacts/

binaries-manifest: ## (Re)write the SHA-256 manifest from a fresh build (only when sources change)
	$(DOCKER_BUILD_RUN)
	cd $(BENCH_OUT) && find . -type f | LC_ALL=C sort | xargs shasum -a 256 > ../../benchmarks/binaries/manifest.sha256

benchmark: binaries ## Score the dev set (benchmarks/corpus) -> benchmarks/results.json (+ README block)
	uv run python scripts/benchmark.py

holdout: binaries ## Score the held-out set at phase boundaries only (ADR-0006 am. 1)
	uv run python scripts/benchmark.py --holdout

holdout-v2: ## Score holdout v2 (real open-source code, ADR-0017): fetches + verifies first
	uv run python scripts/benchmark.py --set holdout-v2

holdout-v2-fetch: ## Fetch holdout v2 third-party files at pinned commits, verify SHA-256 (ADR-0017)
	uv run python scripts/fetch_holdout_v2.py

holdout-v2-sample: holdout-v2-fetch ## Seeded random sample of v2 labels for independent review
	uv run python scripts/holdout_v2_sample.py

holdout-v3: ## Score holdout v3 (headline, ADR-0020/0021): fetches + verifies first, totals only
	uv run python scripts/benchmark.py --set holdout-v3

holdout-v3-fetch: ## Fetch holdout v3 files at pinned commits, verify SHA-256 (ADR-0020)
	uv run python scripts/fetch_holdout_v2.py --set holdout-v3

holdout-v3-sample: holdout-v3-fetch ## Seeded random sample of v3 labels for review (Stop 1)
	uv run python scripts/holdout_v2_sample.py --set holdout-v3

lab-bench: ## PQC lab benchmarks on this machine (native image only) -> lab/results.json + README
	uv run python scripts/lab_bench.py

screenshots: binaries ## README screenshots of the HTML report (headless Chromium, offline, ADR-0018)
	uv run python scripts/screenshots.py

image: ## Build the JANUS container image locally (never pushed; ADR-0018)
	docker build -t janus:local .

mutation: ## Prove key tests fail when the code they guard is broken (always restores)
	uv run python scripts/mutation_check.py

metrics: ## Regenerate metrics/metrics.json from real runs
	uv run python scripts/metrics.py

clean: ## Remove caches and build output
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
