.PHONY: install test cov lint typecheck format

install:
	pip install -e ".[dev]"

test:
	pytest

cov:
	pytest --cov

lint:
	ruff check src tests

typecheck:
	pyright src

format:
	ruff format src tests
