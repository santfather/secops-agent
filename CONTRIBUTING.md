# Contributing to OTF SecOps Agents

## Development setup

```bash
cd OTF_SecOps_agents
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export PYTHONPATH=src
```

## Running tests

```bash
./run.sh test
make test-cov
```

## Docker

```bash
docker compose up --build
```

## Code style

- Python 3.11+
- Type hints on public functions
- Never send forensic artifacts to external services
- Use `panic_wipe()` for local-only data cleanup

## Pull requests

- One logical change per PR.
- Include test updates for behavior changes.
- Document new API fields in `README.md`.
