.PHONY: install test test-unit test-security test-e2e lint typecheck frontend-build demo-fixtures compose-check run

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

install:
	uv venv .venv --python 3.12
	uv pip install --python .venv/bin/python -e ".[dev,mcp,security,ocr,graph,agents,reports]" python-multipart
	cd frontend && npm install

test:
	$(PYTEST)

test-unit:
	$(PYTEST) tests/unit

test-security:
	$(PYTEST) tests/security

test-e2e:
	$(PYTEST) tests/e2e

lint:
	$(RUFF) check backend mcp_servers sandboxes demo_fixtures tests

typecheck:
	$(MYPY) backend/adhiksha mcp_servers sandboxes demo_fixtures

frontend-build:
	cd frontend && npx tsc --noEmit && npm run lint && npm run build

demo-fixtures:
	$(PYTHON) -m demo_fixtures.generator

compose-check:
	docker compose --profile core --profile neo4j --profile redis config --quiet

run:
	./scripts/run_adhiksha.sh
