default:
    @just --list

fmt:
    treefmt

lint:
    ruff check

test:
    uv run pytest
