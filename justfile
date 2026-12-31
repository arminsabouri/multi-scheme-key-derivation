default:
    @just --list

fmt:
    treefmt

lint:
    ruff check
    mypy

test:
    uv run pytest

coverage:
    coverage run -m pytest
    coverage report
