(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const HIGH_CARD_RE = /\b(user_id|request_id|trace_id|session_id|ip_address|client_ip|email|uuid|http\.request\.parameter)\b/i;
  const SECRET_RE = /(?:authorization|api[_-]?key|x-honeycomb-team|dd-api-key)\s*:\s*['"]?(?!\$\{)(?:bearer\s+)?[A-Za-z0-9_\-]{12,}/i;

  const SAMPLE_COSTLY = [
    "receivers:",
    "  otlp:",
    "    protocols:",
    "      http:",
    "",
    "processors:",
    "  attributes:",
    "    actions:",
    "      - key: user_id",
    "        action: insert",
    "        value: dynamic",
    "      - key: request_id",
    "        action: upsert",
    "        value: uuid",
    "",
    "exporters:",
    "  debug:",
    "    verbosity: detailed",
    "  otlp:",
    "    endpoint: http://metrics.prod.example:4317",
    "    tls:",
    "      insecure: true",
    "    headers:",
    "      api-key: sk_live_plaintext_secret_token_987654",
    "",
    "service:",
    "  pipelines:",
    "    metrics:",
    "      receivers: [otlp]",
    "      processors: [attributes]",
    "      exporters: [debug, otlp]",
    "    traces:",
    "      receivers: [otlp]",
    "      processors: [attributes]",
    "      exporters: [otlp]"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "receivers:",
    "  otlp:",
    "    protocols:",
    "      grpc:",
    "      http:",
    "",
    "processors:",
    "  memory_limiter:",
    "    check_interval: 1s",
    "    limit_mib: 1024",
    "    spike_limit_mib: 256",
    "  metricstransform:",
    "    transforms:",
    "      - include: http_server_duration",
    "        action: update",
    "        operations:",
    "          - action: delete_label",
    "            label: user_id",
    "  tail_sampling:",
    "    decision_wait: 10s",
    "  batch:",
    "    send_batch_size: 8192",
    "    timeout: 5s",
    "",
    "exporters:",
    "  otlphttp:",
    "    endpoint: https://otlp.grafana-cloud.example/otlp",
    "    headers:",
    "      Authorization: ${env:OTLP_AUTH_HEADER}",
    "",
    "service:",
    "  pipelines:",
    "    metrics:",
    "      receivers: [otlp]",
    "      processors: [memory_limiter, metricstransform, batch]",
    "      exporters: [otlphttp]",
    "    traces:",
    "      receivers: [otlp]",
    "      processors: [memory_limiter, tail_sampling, batch]",
    "      exporters: [otlphttp]"
  ].join("\n");

  function stripComments(text) {
    return String(text || "").split(/\r?\n/).map(function (ln) {
      return ln.split("#")[0];
    }).join("\n");
  }

  function extractInlineLists(text, key) {
    const out = [];
    const re = new RegExp("\\b" + key + "\\s*:\\s*\\[([^\\]]*)\\]", "gi");
    let m;
    while ((m = re.exec(text)) !== null) {
      out.push(
        m[1].split(",").map(function (x) {
          return x.trim().replace(/^['"]|['"]$/g, "");
        }).filter(Boolean)
      );
    }
    return out;
  }

  function auditYaml(yamlText) {
    const cleaned = stripComments(yamlText);
    const findings = [];

    const procLists = extractInlineLists(cleaned, "processors");
    const expLists = extractInlineLists(cleaned, "exporters");

    const hasMemLimiter = procLists.some(function (p) { return p.includes("memory_limiter"); });
    if (procLists.length === 0 || !hasMemLimiter) {
      findings.push({
        rule_id: "OTEL-001",
        severity: "CRITICAL",
        category: "Collector Resiliency",
        message: "Pipelines do not include the 'memory_limiter' processor (high OOMKill & telemetry-loss risk).",
        remediation: "Define processors.memory_limiter and place it first in every service.pipelines.*.processors list."
      });
    } else {
      const badOrder = procLists.some(function (p) {
        return p.includes("memory_limiter") && p[0] !== "memory_limiter";
      });
      if (badOrder) {
        findings.push({
          rule_id: "OTEL-002",
          severity: "HIGH",
          category: "Pipeline Ordering",
          message: "'memory_limiter' is not the first processor in one or more pipelines.",
          remediation: "Move 'memory_limiter' to index 0 (e.g., processors: [memory_limiter, transform, batch])."
        });
      }
    }

    const hasBatch = procLists.some(function (p) { return p.includes("batch"); });
    if (procLists.length === 0 || !hasBatch) {
      findings.push({
        rule_id: "OTEL-003",
        severity: "HIGH",
        category: "Egress & Ingestion FinOps",
        message: "Pipelines are missing the 'batch' processor, causing excessive network egress and throttling.",
        remediation: "Add 'batch' processor after filtering/transform processors in all pipelines."
      });
    }

    const lines = cleaned.split(/\r?\n/);
    const hcHits = new Set();
    lines.forEach(function (line, idx) {
      const win = (idx > 0 ? lines[idx - 1] + " " : "") + line;
      if (/\b(delete|drop|remove|exclude)/i.test(win)) return;
      const m = HIGH_CARD_RE.exec(line);
      if (m) hcHits.add(m[1]);
    });
    if (hcHits.size > 0) {
      findings.push({
        rule_id: "OTEL-004",
        severity: "CRITICAL",
        category: "Cardinality FinOps",
        message: "High-cardinality attribute(s) referenced without drop/delete transform: " + Array.from(hcHits).sort().slice(0, 5).join(", ") + ".",
        remediation: "Drop high-cardinality labels in metricstransform/transform processors before exporting."
      });
    }

    const debugExps = [];
    expLists.forEach(function (lst) {
      lst.forEach(function (e) {
        if (e.toLowerCase() === "debug" || e.toLowerCase() === "logging") debugExps.push(e);
      });
    });
    if (debugExps.length > 0) {
      findings.push({
        rule_id: "OTEL-005",
        severity: "HIGH",
        category: "Log Volume FinOps",
        message: "Production pipeline exports to verbose '" + debugExps[0] + "' exporter, causing stdout log-cost leaks.",
        remediation: "Remove debug/logging exporters from production service.pipelines."
      });
    }

    if (SECRET_RE.test(cleaned)) {
      findings.push({
        rule_id: "OTEL-006",
        severity: "CRITICAL",
        category: "Secrets Hygiene",
        message: "Hardcoded API key or Bearer token detected in OTel Collector YAML.",
        remediation: "Use environment variable interpolation ('${env:OTEL_EXPORTER_API_KEY}') instead of plaintext secrets."
      });
    }

    const hasInsecure = /\binsecure\s*:\s*true\b/i.test(cleaned);
    const hasRemoteHttp = /endpoint\s*:\s*['"]?http:\/\/(?!localhost|127\.0\.0\.1)/i.test(cleaned);
    if (hasInsecure || hasRemoteHttp) {
      findings.push({
        rule_id: "OTEL-007",
        severity: "MEDIUM",
        category: "Transport Security",
        message: "OTLP exporter uses 'insecure: true' or plaintext 'http://' to a non-localhost endpoint.",
        remediation: "Enable TLS (tls.insecure: false) and use https:// for remote telemetry backends."
      });
    }

    const hasTraces = /^\s*traces\s*:/m.test(cleaned);
    const hasSampler = /\b(tail_sampling|probabilistic_sampler)\b/.test(cleaned);
    if (hasTraces && !hasSampler) {
      findings.push({
        rule_id: "OTEL-008",
        severity: "MEDIUM",
        category: "Trace Sampling FinOps",
        message: "Traces pipeline has no 'tail_sampling' or 'probabilistic_sampler' processor (100% ingestion cost).",
        remediation: "Add 'tail_sampling' to retain 100% of error/slow traces while sampling healthy 2xx traffic."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "FINOPS_OPTIMIZED" : score >= 50 ? "NEEDS_TUNING" : "COST_LEAK_RISK";

    return { pipelineCount: procLists.length, score: score, grade: grade, findings: findings };
  }

  function renderAudit(yamlText) {
    const report = auditYaml(yamlText);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Pipelines: " + report.pipelineCount;
    banner.className = "score-banner " + (report.grade === "FINOPS_OPTIMIZED" ? "pass" : report.grade === "NEEDS_TUNING" ? "warn" : "fail");
    banner.textContent = "OTel FinOps Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 OpenTelemetry Collector FinOps & resiliency checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("yamlInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadCostlyBtn").addEventListener("click", function () {
      input.value = SAMPLE_COSTLY;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_COSTLY;
    renderAudit(input.value);
  });
})();
