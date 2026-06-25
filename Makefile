.PHONY: install test lint lock test-cov deadcode

install:
	python3 -m pip install -r requirements.txt

lock:
	python3 -m pip freeze > requirements-lock.txt

test:
	PYTHONPATH=src pytest -q

lint:
	python3 -m pip install ruff && ruff check src tests

test-cov:
	PYTHONPATH=src pytest -q --cov=src --cov-report=term-missing --cov-fail-under=70

deadcode:
	python3 -m pip install vulture && vulture src --min-confidence 80
