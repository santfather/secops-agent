# SecOps Agents — Usage Guide

**Status:** Working prototype — tested, with UI mockups and passing user tests; not yet production-hardened.

## Purpose

Local AI security assistant for activists and journalists: chat-based audit, log analysis, threat scoring. No cloud upload of forensic data.

## Requirements

- Python 3.11+
- Ollama with a local chat model (e.g. `deepseek-r1:7b`, `llama3.1:8b-instruct`)

## Run

```bash
cd secops-agent
./run.sh
```

- API + UI: http://127.0.0.1:8081/prototype/index.html  

## How to use

1. **Chat audit** — ask about encryption, Signal, VPN, spyware; pick user level in the sidebar.
2. **System log** — paste a log fragment or load a sample, then **Analyze** for threat score and anomalies.
3. Open **Help** for disclaimers (not a replacement for professional forensics such as MVT).

## Limitations

- Does not replace MVT or professional incident response.
- LLM answers may hallucinate — verify critical steps.
- MVT integration is on the roadmap; current build uses parsers, heuristics, and chat.

## Tests

```bash
./run.sh test
```
