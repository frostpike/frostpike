#!/usr/bin/env bash
# ============================================================
# FrostPike — Project initialization script
# Run once after cloning: bash scripts/init_project.sh
# ============================================================

set -euo pipefail

echo "🛡️  Initializing FrostPike development environment..."
echo ""

# Check Python version
python_version=$(python3 --version 2>&1 | awk '{print $2}')
echo "✅ Python: $python_version"

# Create virtual environment
if [ ! -d ".venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv .venv
fi

# Activate
source .venv/bin/activate
echo "✅ Virtual environment activated"

# Upgrade pip
pip install --quiet --upgrade pip

# Install dev dependencies
echo "📥 Installing dependencies..."
pip install --quiet -e ".[dev,langchain,openai,sandbox-restricted]"
echo "✅ Dependencies installed"

# Copy .env template
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo "✅ Created .env from .env.example"
    echo "   ⚠️  Add your API keys to .env before running examples"
fi

# Install pre-commit hooks
pre-commit install
echo "✅ Pre-commit hooks installed"

# Create log directory
mkdir -p logs
echo "✅ Created logs/ directory"

# Run tests to verify setup
echo ""
echo "🧪 Running smoke tests..."
pytest tests/unit/ -q --no-cov --tb=short 2>/dev/null \
    && echo "✅ Tests passing" \
    || echo "⚠️  Some tests failed — implementation stubs need filling in"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✅  FrostPike is ready for development!"
echo ""
echo "   Next steps:"
echo "   1. Add API keys to .env"
echo "   2. make test-unit       — run unit tests"
echo "   3. make demo            — run attack demo"
echo "   4. make lint            — check code quality"
echo ""
echo "   Build order: A (Firewall) → C (Permissions) → B (Policy) → E (LangChain)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
