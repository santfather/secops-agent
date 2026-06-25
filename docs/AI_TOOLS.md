# AI Tools — OTF_SecOps_agents

> Готовность проекта: ~62% | Порт: 8081

## Описание проекта

MVT forensics, Ollama chat audit, log parsers macOS/Linux.

## Рекомендуемые инструменты

| Инструмент | ⭐ Stars | Применение | Приоритет |
|-----------|---------|-----------|----------|
| [mvt](https://github.com/mvt-project/mvt) | 12,507 | Mobile Verification Toolkit — forensics iOS/Android (Pegasus) | ⭐⭐⭐ |
| [nuclei](https://github.com/projectdiscovery/nuclei) | 29,317 | Vulnerability scanner — scan-on-demand в SecOps pipeline | ⭐⭐⭐ |
| [trivy](https://github.com/aquasecurity/trivy) | 36,545 | SBOM + secrets + vuln scan — DevSecOps gate | ⭐⭐⭐ |
| [sentry](https://github.com/getsentry/sentry) | 44,153 | Error tracking — structured logging и алерты | ⭐⭐ |
| [opencti](https://github.com/OpenCTI-Platform/opencti) | 9,577 | YARA/STIX2 IOC feed для MVT-integration | ⭐⭐ |

## План интеграции

- mvt-ios/mvt-android subprocess wrapper (already started)
- nuclei CLI integration для vulnerability scan-on-demand
- opencti-compatible STIX2 IOC cache (planned)

## Общие инструменты (все OTF-проекты)

| Инструмент | Применение |
|-----------|-----------|
| [trivy](https://github.com/aquasecurity/trivy) | SBOM, secrets scan, CI gate |
| [sentry](https://github.com/getsentry/sentry) | Error tracking (optional, self-hosted) |

## Перед выбором библиотеки

1. Stars > 5k и активная поддержка?
2. Не требует облачного API (local-first)?
3. Лицензия совместима с Apache 2.0?
4. Подходит для offline / air-gapped сценариев?
