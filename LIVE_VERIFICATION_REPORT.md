# Live Market & Technical Verification Report — OTel FinOps Guard

- **Cycle:** 87 (2026-12-08 KST)
- **Domain Slug:** `observability-otel-prometheus-finops`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **OpenTelemetry Collector Configuration** (`https://opentelemetry.io/docs/collector/configuration/`)
   - Confirmed official Collector pipeline architecture (`receivers`, `processors`, `exporters`, `service.pipelines`), mandatory `memory_limiter` first-in-chain ordering, and `batch` processor tuning.
2. **Prometheus Metric & Label Naming Best Practices** (`https://prometheus.io/docs/practices/naming/`)
   - Confirmed high-cardinality label pitfalls (`user_id`, `request_id`, `email`, `ip_address`) driving active time-series cost explosions across Prometheus, Mimir, Grafana Cloud, and Datadog.

## 2. Product Positioning & 8 OTel / Prometheus FinOps Rules
**OTel FinOps Guard** is a zero-dependency Python CLI + 100% client-side OpenTelemetry Collector YAML FinOps & reliability auditor:
- `OTEL-001` (CRITICAL): Missing `memory_limiter` processor (OOMKill risk)
- `OTEL-002` (HIGH): `memory_limiter` not placed first in pipeline processor chain
- `OTEL-003` (HIGH): Missing `batch` processor (egress & ingestion overhead)
- `OTEL-004` (CRITICAL): High-cardinality attributes (`user_id`, `request_id`, `ip_address`, `email`, etc.) causing TSDB bill explosions
- `OTEL-005` (HIGH): Production `debug`/`logging` exporter enabled in pipelines (stdout log-cost leak)
- `OTEL-006` (CRITICAL): Hardcoded API keys / Bearer tokens instead of `${env:VAR}`
- `OTEL-007` (MEDIUM): Insecure remote OTLP exporter (`insecure: true` / `http://`)
- `OTEL-008` (MEDIUM): Traces pipeline without `tail_sampling` or `probabilistic_sampler` (100% trace cost bloat)

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 88):** GitHub Public Repo (`OnTechnologyCo/otel-finops-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages OTel Collector FinOps Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro Observability FinOps Pack: Prometheus `prometheus.yml` + Kubernetes DaemonSet `GOMEMLIMIT` right-sizing calculator, Datadog/Grafana Cloud cardinality cost estimator, and CI/CD SARIF gate).
