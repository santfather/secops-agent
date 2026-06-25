# OTF SecOps Agents

Local-first AI security assistant for activists and journalists: chat-based hardening guidance, log analysis, and threat scoring without sending data to the cloud.

## Internet-freedom problem

At-risk users face spyware, account compromise, and unsafe defaults—but professional forensics (MVT, Amnesty Security Lab) is not always available. This agent provides **immediate, offline security guidance** and structured log review while making clear it is not a substitute for full device forensics.

**Audience:** activists, journalists, and NGO staff who need practical, local security advice.

**Status:** Conditionally ready — see [docs/USAGE.md](docs/USAGE.md).

## Build from source

**Requirements:** Python 3.11+, [Ollama](https://ollama.com) recommended for chat (rule-based fallback when offline).

```bash
cd OTF_SecOps_agents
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

## Documentation

- [Usage guide](docs/USAGE.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [License](LICENSE) (Apache-2.0)

## Disclaimer

Does not replace MVT or professional incident response. LLM output may be wrong—verify critical steps.
