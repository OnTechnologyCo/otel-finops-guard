# OTel FinOps Guard

**Zero-Dependency OpenTelemetry Collector & Prometheus Cardinality FinOps Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/otel-finops-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/otel-finops-guard/releases/tag/v1.0.0

## Why OTel FinOps Guard?
Misconfigured OpenTelemetry Collector pipelines cause two major cloud drains: Collector OOMKill crashes (missing or misordered `memory_limiter`) and exploding Datadog / Grafana Cloud / Prometheus bills from high-cardinality labels (`user_id`, `request_id`, `ip_address`), production `debug` exporters, and unsampled traces. `otel-finops-guard` audits `otel-collector-config.yaml` in milliseconds with zero external dependencies.

## 8 OpenTelemetry & Prometheus FinOps Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `OTEL-001` | CRITICAL | Collector Resiliency | Missing `memory_limiter` processor (OOMKill risk) |
| `OTEL-002` | HIGH | Pipeline Ordering | `memory_limiter` not placed first in `processors` |
| `OTEL-003` | HIGH | Egress FinOps | Missing `batch` processor in pipelines |
| `OTEL-004` | CRITICAL | Cardinality FinOps | High-cardinality labels (`user_id`, `request_id`, etc.) without drop/delete |
| `OTEL-005` | HIGH | Log Volume FinOps | Production `debug`/`logging` exporter enabled in pipelines |
| `OTEL-006` | CRITICAL | Secrets Hygiene | Hardcoded API keys / Bearer tokens instead of `${env:VAR}` |
| `OTEL-007` | MEDIUM | Transport Security | Insecure remote OTLP exporter (`insecure: true` or `http://`) |
| `OTEL-008` | MEDIUM | Trace Sampling | Traces pipeline without `tail_sampling` or `probabilistic_sampler` |

## Quickstart (CLI)
```bash
python cli/otel_finops_guard.py samples/hardened_otel_collector.yaml
python cli/otel_finops_guard.py samples/costly_otel_collector.yaml --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
