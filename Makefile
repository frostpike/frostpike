# ============================================================
# AgentSec — Developer Makefile
# ============================================================

.PHONY: help install install-dev lint format typecheck test test-unit \
        test-integration test-attacks clean build publish docs

# Default target
help:
	@echo ""
	@echo "  AgentSec Developer Commands"
	@echo "  ─────────────────────────────────────────────"
	@echo "  make install          Install core package"
	@echo "  make install-dev      Install with all dev dependencies"
	@echo "  make lint             Run ruff linter"
	@echo "  make format           Auto-format code (black + isort)"
	@echo "  make typecheck        Run mypy type checking"
	@echo "  make test             Run full test suite"
	@echo "  make test-unit        Run unit tests only (fast)"
	@echo "  make test-integration Run integration tests"
	@echo "  make test-attacks     Run attack scenario tests"
	@echo "  make clean            Remove build artifacts"
	@echo "  make build            Build distribution packages"
	@echo "  make publish          Publish to PyPI"
	@echo "  make docs             Serve documentation locally"
	@echo "  make demo             Run attack demo"
	@echo ""

# ── Installation ───────────────────────────────────────────

install:
	pip install -e .

install-dev:
	pip install -e ".[dev,langchain,openai,sandbox-restricted,ml]"
	pre-commit install

install-all:
	pip install -e ".[all,dev]"

# ── Code Quality ───────────────────────────────────────────

lint:
	ruff check agentsec/ tests/
	@echo "✅ Linting passed"

format:
	black agentsec/ tests/ examples/
	isort agentsec/ tests/ examples/
	@echo "✅ Formatting complete"

format-check:
	black --check agentsec/ tests/
	isort --check-only agentsec/ tests/

typecheck:
	mypy agentsec/
	@echo "✅ Type checking passed"

# ── Testing ────────────────────────────────────────────────

test:
	pytest tests/ -m "not slow"

test-unit:
	pytest tests/unit/ -m "unit" --no-cov -q

test-integration:
	pytest tests/integration/ -m "integration"

test-attacks:
	pytest tests/attacks/ -m "attack" -v

test-all:
	pytest tests/ --run-slow

test-coverage:
	pytest tests/ --cov=agentsec --cov-report=html
	@echo "✅ Coverage report: htmlcov/index.html"

# ── CI shortcut ────────────────────────────────────────────

ci: format-check lint typecheck test
	@echo "✅ All CI checks passed"

# ── Build & Publish ────────────────────────────────────────

clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache htmlcov .mypy_cache
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	@echo "✅ Cleaned"

build: clean
	pip install build
	python -m build
	@echo "✅ Distribution packages built in dist/"

publish: build
	pip install twine
	twine check dist/*
	twine upload dist/*

publish-test: build
	twine upload --repository testpypi dist/*

# ── Documentation ──────────────────────────────────────────

docs:
	pip install mkdocs mkdocs-material
	mkdocs serve

docs-build:
	mkdocs build

# ── Demo ───────────────────────────────────────────────────

demo:
	@echo "🚨 Running prompt injection attack demo..."
	python examples/attack_demos/prompt_injection_demo.py

demo-exfiltration:
	@echo "🚨 Running data exfiltration attack demo..."
	python examples/attack_demos/exfiltration_demo.py

# ── Docker ─────────────────────────────────────────────────

docker-build:
	docker build -t agentsec:latest .

docker-test:
	docker run --rm agentsec:latest pytest tests/unit/

# ── Utilities ──────────────────────────────────────────────

generate-signatures:
	python scripts/generate_signatures.py

update-deps:
	pip-compile pyproject.toml --upgrade
