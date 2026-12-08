#!/usr/bin/env python3
"""OTel FinOps Guard — Zero-Dependency OpenTelemetry Collector & Cardinality FinOps Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

HIGH_CARD_LABEL_RE = re.compile(
    r"\b(user_id|request_id|trace_id|session_id|ip_address|client_ip|email|uuid|http\.request\.parameter)\b",
    re.IGNORECASE,
)
SECRET_LITERAL_RE = re.compile(
    r"(?:authorization|api[_-]?key|x-honeycomb-team|dd-api-key)\s*:\s*['\"]?(?!\$\{)(?:bearer\s+)?[A-Za-z0-9_\-]{12,}",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def strip_yaml_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def extract_inline_lists(section_text: str, key: str) -> List[List[str]]:
    results: List[List[str]] = []
    for m in re.finditer(rf"\b{key}\s*:\s*\[([^\]]*)\]", section_text, re.IGNORECASE):
        items = [x.strip().strip("'\"") for x in m.group(1).split(",") if x.strip()]
        results.append(items)
    return results


def audit_otel_yaml(yaml_text: str) -> Dict[str, Any]:
    cleaned = strip_yaml_comments(yaml_text)
    findings: List[Finding] = []

    proc_lists = extract_inline_lists(cleaned, "processors")
    exp_lists = extract_inline_lists(cleaned, "exporters")

    # OTEL-001 & OTEL-002: memory_limiter presence & first-in-chain ordering
    has_mem_limiter = any("memory_limiter" in p for p in proc_lists)
    if not proc_lists or not has_mem_limiter:
        findings.append(
            Finding(
                rule_id="OTEL-001",
                severity="CRITICAL",
                category="Collector Resiliency",
                message="Pipelines do not include the 'memory_limiter' processor (high OOMKill & telemetry-loss risk).",
                remediation="Define processors.memory_limiter and place it first in every service.pipelines.*.processors list.",
            )
        )
    else:
        bad_order = [p for p in proc_lists if "memory_limiter" in p and p[0] != "memory_limiter"]
        if bad_order:
            findings.append(
                Finding(
                    rule_id="OTEL-002",
                    severity="HIGH",
                    category="Pipeline Ordering",
                    message="'memory_limiter' is not the first processor in one or more pipelines.",
                    remediation="Move 'memory_limiter' to index 0 (e.g., processors: [memory_limiter, transform, batch]).",
                )
            )

    # OTEL-003: batch processor
    has_batch = any("batch" in p for p in proc_lists)
    if not proc_lists or not has_batch:
        findings.append(
            Finding(
                rule_id="OTEL-003",
                severity="HIGH",
                category="Egress & Ingestion FinOps",
                message="Pipelines are missing the 'batch' processor, causing excessive network egress and backend throttling.",
                remediation="Add 'batch' processor after filtering/transform processors in all pipelines.",
            )
        )

    # OTEL-004: High-cardinality labels added/inserted (ignore lines deleting/dropping them)
    hc_hits = []
    lines = cleaned.splitlines()
    for idx, line in enumerate(lines):
        window = (lines[idx - 1] + " " if idx > 0 else "") + line
        if re.search(r"\b(delete|drop|remove|exclude)", window, re.IGNORECASE):
            continue
        m = HIGH_CARD_LABEL_RE.search(line)
        if m:
            hc_hits.append(m.group(1))
    if hc_hits:
        unique_hits = sorted(set(hc_hits))
        findings.append(
            Finding(
                rule_id="OTEL-004",
                severity="CRITICAL",
                category="Cardinality FinOps",
                message=f"High-cardinality attribute(s) referenced without drop/delete transform: {', '.join(unique_hits[:5])}.",
                remediation="Drop high-cardinality labels in metricstransform/transform processors before exporting to Prometheus/SaaS.",
            )
        )

    # OTEL-005: debug/logging exporter in pipelines
    debug_exps = [e for lst in exp_lists for e in lst if e.lower() in {"debug", "logging"}]
    if debug_exps:
        findings.append(
            Finding(
                rule_id="OTEL-005",
                severity="HIGH",
                category="Log Volume FinOps",
                message=f"Production pipeline exports to verbose '{debug_exps[0]}' exporter, causing stdout log-cost leaks.",
                remediation="Remove debug/logging exporters from production service.pipelines.",
            )
        )

    # OTEL-006: Hardcoded secrets/API keys
    if SECRET_LITERAL_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="OTEL-006",
                severity="CRITICAL",
                category="Secrets Hygiene",
                message="Hardcoded API key or Bearer token detected in OTel Collector YAML.",
                remediation="Use environment variable interpolation (e.g., '${env:OTEL_EXPORTER_API_KEY}') instead of plaintext secrets.",
            )
        )

    # OTEL-007: Insecure remote OTLP exporter
    has_insecure_flag = bool(re.search(r"\binsecure\s*:\s*true\b", cleaned, re.IGNORECASE))
    has_remote_http = bool(
        re.search(r"endpoint\s*:\s*['\"]?http://(?!localhost|127\.0\.0\.1)", cleaned, re.IGNORECASE)
    )
    if has_insecure_flag or has_remote_http:
        findings.append(
            Finding(
                rule_id="OTEL-007",
                severity="MEDIUM",
                category="Transport Security",
                message="OTLP exporter uses 'insecure: true' or plaintext 'http://' to a non-localhost endpoint.",
                remediation="Enable TLS (tls.insecure: false) and use https:// for remote telemetry backends.",
            )
        )

    # OTEL-008: Traces pipeline without sampling
    has_traces_pipeline = bool(re.search(r"^\s*traces\s*:", cleaned, re.MULTILINE))
    has_sampler = bool(re.search(r"\b(tail_sampling|probabilistic_sampler)\b", cleaned))
    if has_traces_pipeline and not has_sampler:
        findings.append(
            Finding(
                rule_id="OTEL-008",
                severity="MEDIUM",
                category="Trace Sampling FinOps",
                message="Traces pipeline has no 'tail_sampling' or 'probabilistic_sampler' processor (100% ingestion cost).",
                remediation="Add 'tail_sampling' to retain 100% of error/slow traces while sampling healthy 2xx traffic.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "FINOPS_OPTIMIZED"
    elif score >= 50:
        grade = "NEEDS_TUNING"
    else:
        grade = "COST_LEAK_RISK"

    return {
        "pipelineCount": len(proc_lists),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OTel FinOps Guard — OpenTelemetry Collector & Cardinality FinOps Auditor"
    )
    parser.add_argument("config_file", help="Path to otel-collector-config.yaml")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.config_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    report = audit_otel_yaml(path.read_text(encoding="utf-8-sig"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"OTel FinOps Guard — {path.name}")
        print(f"Pipelines: {report['pipelineCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: OpenTelemetry Collector config is FinOps-optimized and resilient.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
