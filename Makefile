.PHONY: reproduce

reproduce:
	uv sync --extra analysis --frozen
	uv run python scripts/generate_tables.py
	uv run python scripts/generate_figures.py
