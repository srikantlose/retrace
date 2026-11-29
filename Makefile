.PHONY: install demo demo-reset serve test lint

install:
	uv sync

demo:
	uv run retrace demo

demo-reset:
	uv run retrace demo --reset

serve:
	uv run retrace serve --case demo

test:
	uv run pytest

lint:
	uv run ruff check src tests
