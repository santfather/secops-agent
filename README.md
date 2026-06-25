# SecOps Agent

Local-first AI security assistant for activists and journalists: chat-based hardening guidance, log analysis, and threat scoring without sending data to the cloud.

## Internet-freedom problem

At-risk users face spyware, account compromise, and unsafe defaults—but professional forensics (MVT, Amnesty Security Lab) is not always available. This agent provides **immediate, offline security guidance** and structured log review while making clear it is not a substitute for full device forensics.

**Audience:** activists, journalists, and NGO staff who need practical, local security advice.

**Status:** Working prototype — tested, with UI mockups and passing user tests; not yet production-hardened.

## Project status

**What works now**

- FastAPI backend with chat audit and log analysis endpoints (`./run.sh test` — 12 unit tests pass, 1 skipped).
- Rule-based fallback when Ollama is offline; threat scoring, IOC matching, and anomaly detection on pasted or system logs.
- Static prototype UI at `/prototype/index.html` with chat, log analysis, and threat-score dashboard (screenshot in `docs/images/dashboard.png`).

**What is prototype / mockup**

- HTML prototype UI (not a packaged desktop app).
- MVT integration adapter present; full forensic workflow is not production-ready.

**What is not done yet / planned**

- Production hardening (signed releases, hardened defaults).
- Full MVT end-to-end workflow in UI.
- TODO: expanded automated integration tests against live Ollama.

## Build from source

**Requirements:** Python 3.11+, [Ollama](https://ollama.com) recommended for chat (rule-based fallback when offline).

```bash
git clone https://github.com/santfather/secops-agent.git
cd secops-agent
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export PYTHONPATH="${PWD}/src"
./run.sh test
```

Optional Docker:

```bash
docker compose up --build
```

## Run / usage

```bash
./run.sh
```

- API: http://127.0.0.1:8081  
- UI: http://127.0.0.1:8081/prototype/index.html  

Use **Chat audit** for security questions; paste or load logs under **System log** and click **Analyze**.

![SecOps dashboard — chat audit, log analysis, threat score](docs/images/dashboard.png)

## Safety & AI limitations

All chat and log-summary output passes through a shared advisory safeguard (`src/secops/llm/llm_safety.py`):

- **Rule-based fallback** when Ollama is unavailable — baseline security guidance still works offline.
- **Confidence label** (`low` / `medium`) and **AI-generated** flag on every advisory response.
- **Standard caution** appended in the API and shown in the UI: verify critical steps; not a substitute for MVT or professional incident response.

LLM output may be wrong — verify encryption, account, and forensic steps independently.

## Documentation

- [Usage guide](docs/USAGE.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [License](LICENSE) (Apache-2.0)

## Disclaimer

Does not replace MVT or professional incident response. LLM output may be wrong—verify critical steps.
