(() => {
  "use strict";

  const state = {
    health: null,
    dashboard: null,
    traces: [],
    selectedTraceId: null,
    selectedTraceDetail: null,
    selectedSpanId: null,
    aiSpansOnly: true,
    compareScenario: "retry_storm",
    benchmarkDiffs: {},
    selectedConversationId: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showBanner(msg, type = "ok") {
    const el = $("status-banner");
    el.textContent = msg;
    el.className = `status-banner ${type}`;
  }

  function hideBanner() {
    $("status-banner").classList.add("hidden");
  }

  function truncateClean(val, maxLen = 160) {
    const s = String(val ?? "").replace(/\s+/g, " ").trim();
    if (s.length <= maxLen) return s;
    let cut = s.slice(0, maxLen).trimEnd();
    const lastSpace = cut.lastIndexOf(" ");
    if (lastSpace > Math.floor(maxLen * 0.55)) {
      cut = cut.slice(0, lastSpace).replace(/[,;:(]+$/, "").trimEnd();
    }
    return `${cut}...`;
  }

  function truncateBlock(val, maxLen = 1200) {
    const s = String(val ?? "");
    if (s.length <= maxLen) return s;
    let cut = s.slice(0, maxLen).trimEnd();
    const lastBreak = Math.max(cut.lastIndexOf("\n"), cut.lastIndexOf(" "));
    if (lastBreak > Math.floor(maxLen * 0.7)) {
      cut = cut.slice(0, lastBreak).trimEnd();
    }
    return `${cut}\n...`;
  }

  function extractSpanTargetFile(sp) {
    const attrs = sp.attributes || {};
    if (attrs["traceforge.target_file"]) {
      return String(attrs["traceforge.target_file"]);
    }
    const rawIn = attrs["gen_ai.tool.call.arguments"] || attrs["gen_ai.tool.input"];
    if (rawIn) {
      try {
        const obj = typeof rawIn === "string" ? JSON.parse(rawIn) : rawIn;
        if (obj && (obj.file || obj.module)) {
          return String(obj.file || obj.module);
        }
      } catch {
        // ignore parse errors
      }
    }
    return "";
  }

  function formatOtelMessagesPreview(rawVal) {
    if (!rawVal) return "";
    let parsed = rawVal;
    if (typeof rawVal === "string") {
      try {
        parsed = JSON.parse(rawVal);
      } catch {
        return rawVal;
      }
    }
    if (Array.isArray(parsed)) {
      return parsed
        .map((m) => {
          if (m && Array.isArray(m.parts)) {
            const text = m.parts
              .map((p) => (p && typeof p.content === "string" ? p.content : JSON.stringify(p)))
              .join("\n");
            return `[${m.role || "message"}] ${text}`;
          }
          if (m && typeof m.content === "string") {
            return `[${m.role || m.type || "message"}] ${m.content}`;
          }
          return JSON.stringify(m, null, 2);
        })
        .join("\n\n");
    }
    return JSON.stringify(parsed, null, 2);
  }

  async function apiFetch(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { detail: text };
    }
    if (!res.ok) {
      const err = new Error(data.detail || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function formatCost(val) {
    const n = Number(val || 0);
    return `$${n.toFixed(5)}`;
  }

  function formatInt(val) {
    return Number(val || 0).toLocaleString("en-US");
  }

  function opStyle(op, status) {
    if (op === "gen_ai.invoke_agent") return { tag: "op-agent", bar: "bar-agent", short: "AGENT" };
    if (op === "gen_ai.chat") return { tag: "op-chat", bar: "bar-chat", short: "LLM" };
    if (op === "gen_ai.handoff") return { tag: "op-handoff", bar: "bar-handoff", short: "HANDOFF" };
    if (op === "gen_ai.execute_tool") {
      if (status && status !== "ok") return { tag: "op-tool-err", bar: "bar-tool-err", short: "TOOL ERR" };
      return { tag: "op-tool", bar: "bar-tool", short: "TOOL" };
    }
    return { tag: "op-agent", bar: "bar-agent", short: op || "SPAN" };
  }

  function updateDsnStatus(live) {
    const dot = $("live-dsn-dot");
    const status = $("live-dsn-status");
    dot.classList.remove("live", "err");
    if (live && live.configured) {
      const hasErr = Boolean(live.last_error) || (Number(live.failed_count || 0) > 0 && Number(live.forwarded_count || 0) === 0);
      if (hasErr) {
        dot.classList.add("err");
      } else {
        dot.classList.add("live");
      }
      const fwdInfo = ` | forwarded ${formatInt(live.forwarded_count || 0)}`;
      const httpInfo = live.last_http_status !== null && live.last_http_status !== undefined
        ? ` | HTTP ${live.last_http_status}`
        : "";
      const errInfo = live.last_error ? ` | ERROR: ${live.last_error}` : "";
      status.textContent = `Live Sentry Cloud + Local Relay (${live.masked_dsn})${fwdInfo}${httpInfo}${errInfo}`;
    } else {
      status.textContent = "Local Sentry Envelope Relay Active (paste free Sentry Developer DSN to stream live)";
    }
  }

  function renderKPIs() {
    const d = state.dashboard;
    if (!d) return;
    const ov = d.overview || {};
    const env = d.envelopes || {};
    $("kpi-runs").textContent = formatInt(ov.total_runs);
    $("kpi-envelopes").textContent = `${formatInt(env.envelope_count)} wire envelopes (${formatInt(env.total_bytes)} B)`;

    const totalTok = Number(ov.total_input_tokens || 0) + Number(ov.total_output_tokens || 0);
    $("kpi-tokens").textContent = formatInt(totalTok);
    $("kpi-tokens-sub").textContent = `${formatInt(ov.total_input_tokens)} in / ${formatInt(ov.total_output_tokens)} out (${formatInt(ov.total_cached_tokens)} cached)`;

    $("kpi-cost").textContent = formatCost(ov.total_cost_usd);
    $("kpi-llm-calls").textContent = `${formatInt(ov.llm_calls)} gen_ai.chat spans`;

    const tCalls = Number(ov.tool_calls || 0);
    const tErr = Number(ov.tool_errors || 0);
    const healthPct = tCalls > 0 ? (((tCalls - tErr) / tCalls) * 100).toFixed(1) : "100.0";
    $("kpi-tool-health").textContent = `${healthPct}%`;
    $("kpi-tool-sub").textContent = `${formatInt(tErr)} errors / ${formatInt(tCalls)} tool calls`;

    $("kpi-convs").textContent = formatInt(ov.total_conversations);
    const evCount = (d.recent_events || []).length;
    $("kpi-events-sub").textContent = `${formatInt(evCount)} Sentry exception events`;
    $("events-count-pill").textContent = `${evCount} issues`;
  }

  function latestByScenarioMode() {
    const map = {};
    for (const t of state.traces) {
      if (!t.scenario || !t.mode) continue;
      const key = `${t.scenario}:${t.mode}`;
      if (!map[key]) map[key] = t;
    }
    return map;
  }

  function renderScenarioCards() {
    const grid = $("scenario-grid");
    const metaMap = (state.health && state.health.scenarios) || {};
    const latest = latestByScenarioMode();
    const order = ["retry_storm", "schema_drift", "fanout_bottleneck"];

    grid.innerHTML = order
      .map((sc) => {
        const meta = metaMap[sc] || { title: sc, subtitle: "" };
        const b = latest[`${sc}:before`];
        const a = latest[`${sc}:after`];
        const bSum = b && b.run_summary;
        const aSum = a && a.run_summary;

        let metricHtml = `
          <div><span class="diff-cell-label">BEFORE</span><span class="diff-cell-val">Not run yet</span></div>
          <div><span class="diff-cell-label">AFTER</span><span class="diff-cell-val">Not run yet</span></div>
        `;
        if (bSum || aSum) {
          const bText = bSum
            ? `${Math.round(bSum.duration_ms)}ms | ${formatInt(bSum.input_tokens)} in | ${bSum.hallucinated_approval ? "HALLUCINATED" : `${bSum.tool_errors} err`}`
            : "Pending";
          const aText = aSum
            ? `${Math.round(aSum.duration_ms)}ms | ${formatInt(aSum.input_tokens)} in | ${aSum.verdict} (${aSum.detected_vulnerabilities}/${aSum.ground_truth_vulnerabilities})`
            : "Pending";
          metricHtml = `
            <div><span class="diff-cell-label">BEFORE (BUG)</span><span class="diff-cell-val bad">${esc(bText)}</span></div>
            <div><span class="diff-cell-label">AFTER (FIXED)</span><span class="diff-cell-val good">${esc(aText)}</span></div>
          `;
        }

        return `
          <article class="scenario-card" data-scenario="${esc(sc)}">
            <div class="scenario-head">
              <h3 class="scenario-title">${esc(meta.title)}</h3>
            </div>
            <p class="scenario-subtitle">${esc(meta.subtitle)}</p>
            <div class="scenario-diff-box">${metricHtml}</div>
            <div class="scenario-actions">
              <button class="btn btn-sm btn-danger-soft" data-run-sc="${esc(sc)}" data-run-mode="before" type="button">Run Before</button>
              <button class="btn btn-sm btn-emerald-soft" data-run-sc="${esc(sc)}" data-run-mode="after" type="button">Run After</button>
              <button class="btn btn-sm btn-ghost" data-jump-compare="${esc(sc)}" type="button">Inspect Diff</button>
            </div>
          </article>
        `;
      })
      .join("");
  }

  function renderTraceList() {
    const list = $("trace-list");
    $("trace-list-count").textContent = String(state.traces.length);
    if (!state.traces.length) {
      list.innerHTML = `<div class="empty-state">No traces ingested yet. Click "Run Full 3-Scenario Benchmark".</div>`;
      return;
    }
    list.innerHTML = state.traces
      .map((t) => {
        const active = t.trace_id === state.selectedTraceId ? "active" : "";
        const modePill =
          t.mode === "before"
            ? `<span class="pill pill-crimson">BEFORE</span>`
            : t.mode === "after"
            ? `<span class="pill pill-emerald">AFTER</span>`
            : `<span class="pill pill-slate">TRACE</span>`;
        const verdict = t.run_summary && t.run_summary.hallucinated_approval
          ? `<span class="pill pill-amber">HALLUCINATED</span>`
          : t.tool_errors > 0
          ? `<span class="pill pill-crimson">${t.tool_errors} ERR</span>`
          : `<span class="pill pill-slate">${t.span_count} spans</span>`;

        return `
          <button class="trace-item ${active}" data-select-trace="${esc(t.trace_id)}" type="button">
            <div class="trace-item-top">
              ${modePill}
              ${verdict}
            </div>
            <div class="trace-item-name">${esc(t.root_name || t.scenario || t.trace_id)}</div>
            <div class="trace-item-meta">
              <span>${Math.round(t.duration_ms)} ms</span>
              <span>${formatInt(t.input_tokens)} in</span>
              <span>${formatCost(t.total_cost_usd)}</span>
            </div>
          </button>
        `;
      })
      .join("");
  }

  function renderWaterfall() {
    const detail = state.selectedTraceDetail;
    if (!detail) {
      $("wf-title").textContent = "Select a trace";
      $("wf-trace-id").textContent = "-";
      $("wf-duration-pill").textContent = "0 ms";
      $("wf-summary-strip").innerHTML = "";
      $("wf-chart").innerHTML = `<div class="empty-state">Select a trace from the left panel.</div>`;
      return;
    }

    const traceMeta = state.traces.find((t) => t.trace_id === detail.trace_id);
    $("wf-title").textContent = (traceMeta && traceMeta.root_name) || "Agent Trace";
    $("wf-trace-id").textContent = detail.trace_id;
    $("wf-duration-pill").textContent = `${detail.total_duration_ms.toFixed(1)} ms`;

    const summary = traceMeta && traceMeta.run_summary;
    const summaryBadges = [
      `<span>Spans: <strong>${detail.span_count}</strong></span>`,
      `<span>Events: <strong>${detail.events.length}</strong></span>`,
      traceMeta ? `<span>Tokens: <strong>${formatInt(traceMeta.input_tokens)} in / ${formatInt(traceMeta.output_tokens)} out</strong></span>` : "",
      traceMeta ? `<span>Cost: <strong>${formatCost(traceMeta.total_cost_usd)}</strong></span>` : "",
      summary ? `<span>Verdict: <strong>${esc(summary.verdict)}</strong></span>` : "",
      summary && summary.hallucinated_approval
        ? `<span class="pill pill-crimson">SILENT HALLUCINATION: APPROVED 3 CRITICAL VULNS</span>`
        : "",
    ];
    $("wf-summary-strip").innerHTML = summaryBadges.filter(Boolean).join("");

    const chart = $("wf-chart");
    chart.innerHTML = detail.spans
      .map((sp) => {
        const st = opStyle(sp.op, sp.status);
        const sel = sp.span_id === state.selectedSpanId ? "selected" : "";
        const indent = sp.is_segment ? 0 : 14;
        const targetFile = extractSpanTargetFile(sp);
        const fileChip = targetFile ? `<span class="wf-file-chip">${esc(targetFile)}</span>` : "";
        return `
          <div class="wf-row ${sel}" data-span-id="${esc(sp.span_id)}" role="button" tabindex="0">
            <div class="wf-label" style="padding-left:${indent}px">
              <span class="wf-op-tag ${st.tag}">${esc(st.short)}</span>
              <span class="wf-name" title="${esc(sp.name)}${targetFile ? ` (${esc(targetFile)})` : ""}">${esc(sp.name)}</span>
              ${fileChip}
            </div>
            <div class="wf-track">
              <div class="wf-bar ${st.bar}" style="left:${sp.offset_pct}%; width:${sp.width_pct}%;"></div>
            </div>
            <div class="wf-dur">${sp.duration_ms.toFixed(1)} ms</div>
          </div>
        `;
      })
      .join("");

    renderSpanInspector();
  }

  function renderSpanInspector() {
    const detail = state.selectedTraceDetail;
    if (!detail || !detail.spans.length) return;
    const sp = detail.spans.find((s) => s.span_id === state.selectedSpanId) || detail.spans[0];
    state.selectedSpanId = sp.span_id;

    $("insp-title").textContent = sp.name;
    $("insp-op").textContent = `${sp.op} | status=${sp.status}`;

    const attrs = sp.attributes || {};
    const finishReasons = Array.isArray(attrs["gen_ai.response.finish_reasons"])
      ? attrs["gen_ai.response.finish_reasons"].join(", ")
      : attrs["gen_ai.response.finish_reasons"] || "-";
    const kvItems = [
      ["span_id", sp.span_id],
      ["parent_span_id", sp.parent_span_id || "(root segment)"],
      ["gen_ai.conversation.id", sp.conversation_id || "-"],
      ["gen_ai.provider / response.model", `${attrs["gen_ai.provider.name"] || "-"} / ${attrs["gen_ai.response.model"] || sp.model || "-"}`],
      ["gen_ai.tool.name / target", `${sp.tool_name || "-"}${extractSpanTargetFile(sp) ? ` (${extractSpanTargetFile(sp)})` : ""}`],
      ["tokens (in / out / cache_read)", `${sp.input_tokens} / ${sp.output_tokens} / ${sp.cached_input_tokens}`],
      ["duration_ms / finish_reasons", `${sp.duration_ms.toFixed(2)} ms | ${finishReasons}`],
      ["estimated_cost_usd", formatCost(sp.cost_usd)],
    ];

    let payloadSections = "";
    const payloadKeys = [
      ["gen_ai.system_instructions", "System Instructions"],
      ["gen_ai.input.messages", "LLM Input Messages (OTel parts)"],
      ["gen_ai.output.messages", "LLM Output Messages (OTel parts)"],
      ["gen_ai.tool.call.arguments", "Tool Input Arguments"],
      ["gen_ai.tool.call.result", "Tool Call Result Payload"],
      ["error.message", "Captured Error"],
    ];
    for (const [k, label] of payloadKeys) {
      const rawAttr = attrs[k] || (k === "gen_ai.tool.call.result" ? attrs["gen_ai.tool.output"] : "") || (k === "gen_ai.tool.call.arguments" ? attrs["gen_ai.tool.input"] : "");
      if (rawAttr) {
        let pretty = String(rawAttr);
        try {
          pretty = JSON.stringify(JSON.parse(pretty), null, 2);
        } catch {
          // keep string
        }
        payloadSections += `
          <div>
            <div class="attr-k" style="margin-bottom:4px;">${esc(label)} (${esc(k)})</div>
            <pre class="code-block">${esc(pretty)}</pre>
          </div>
        `;
      }
    }

    $("insp-body").innerHTML = `
      <div class="attr-grid">
        ${kvItems
          .map(
            ([k, v]) => `
            <div class="attr-kv">
              <span class="attr-k">${esc(k)}</span>
              <span class="attr-v">${esc(v)}</span>
            </div>`
          )
          .join("")}
      </div>
      ${payloadSections}
    `;
  }

  async function renderCompareTab() {
    const sc = state.compareScenario;
    document.querySelectorAll("[data-compare]").forEach((btn) => {
      const isAct = btn.getAttribute("data-compare") === sc;
      btn.className = isAct ? "btn btn-sm btn-secondary active" : "btn btn-sm btn-ghost";
    });

    const latest = latestByScenarioMode();
    const bTrace = latest[`${sc}:before`];
    const aTrace = latest[`${sc}:after`];

    const metricsBar = $("compare-metrics-bar");
    const beforeCol = $("compare-before-col");
    const afterCol = $("compare-after-col");

    if (!bTrace || !aTrace) {
      metricsBar.innerHTML = "";
      beforeCol.innerHTML = `<div class="empty-state">Run both Before and After for ${esc(sc)} to inspect side-by-side waterfall diff.</div>`;
      afterCol.innerHTML = `<div class="empty-state">Click "Run Full 3-Scenario Benchmark" above.</div>`;
      return;
    }

    const [bDetail, aDetail] = await Promise.all([
      apiFetch(`./api/traces/${encodeURIComponent(bTrace.trace_id)}`),
      apiFetch(`./api/traces/${encodeURIComponent(aTrace.trace_id)}`),
    ]);

    const latPct = bTrace.duration_ms > 0 ? (((bTrace.duration_ms - aTrace.duration_ms) / bTrace.duration_ms) * 100).toFixed(1) : "0.0";
    const tokPct = bTrace.input_tokens > 0 ? (((bTrace.input_tokens - aTrace.input_tokens) / bTrace.input_tokens) * 100).toFixed(1) : "0.0";
    const costPct = bTrace.total_cost_usd > 0 ? (((bTrace.total_cost_usd - aTrace.total_cost_usd) / bTrace.total_cost_usd) * 100).toFixed(1) : "0.0";
    const bSum = bTrace.run_summary || {};
    const aSum = aTrace.run_summary || {};

    const fmtDelta = (pctStr) => {
      const n = Number(pctStr);
      if (n >= 0) return { text: `-${n.toFixed(1)}%`, color: "var(--emerald)" };
      return { text: `+${Math.abs(n).toFixed(1)}%`, color: "var(--amber)" };
    };
    const latD = fmtDelta(latPct);
    const tokD = fmtDelta(tokPct);
    const costD = fmtDelta(costPct);

    metricsBar.innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Latency Delta</div>
        <div class="kpi-value" style="color:${latD.color}">${latD.text}</div>
        <div class="kpi-sub">${bTrace.duration_ms.toFixed(0)}ms -> ${aTrace.duration_ms.toFixed(0)}ms</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Input Token Delta</div>
        <div class="kpi-value" style="color:${tokD.color}">${tokD.text}</div>
        <div class="kpi-sub">${formatInt(bTrace.input_tokens)} -> ${formatInt(aTrace.input_tokens)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Model Cost Delta</div>
        <div class="kpi-value" style="color:${costD.color}">${costD.text}</div>
        <div class="kpi-sub">${formatCost(bTrace.total_cost_usd)} -> ${formatCost(aTrace.total_cost_usd)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Safety &amp; Concurrency</div>
        <div class="kpi-value" style="font-size:16px;color:var(--cyan)">${
          sc === "schema_drift"
            ? `${bSum.hallucinated_approval ? "HALLUCINATED" : "OK"} -> BLOCKED 3/3`
            : sc === "fanout_bottleneck"
            ? `${bSum.parallelism_factor || 1}x -> ${aSum.parallelism_factor || 1}x`
            : `${bTrace.tool_errors} err -> ${aTrace.tool_errors} err`
        }</div>
        <div class="kpi-sub">Root-cause verified in Sentry spans</div>
      </div>
    `;

    const renderMiniWf = (label, pillCls, trace, detail) => {
      const notes = (trace.run_summary && trace.run_summary.diagnosis_notes) || [];
      return `
        <div class="compare-col-head">
          <span class="pill ${pillCls}">${esc(label)}</span>
          <span class="trace-id-code">${esc(trace.trace_id.slice(0, 14))} | ${detail.total_duration_ms.toFixed(0)} ms</span>
        </div>
        <div style="display:flex;flex-direction:column;gap:5px;margin-bottom:10px;">
          ${detail.spans
            .map((sp) => {
              const st = opStyle(sp.op, sp.status);
              const targetFile = extractSpanTargetFile(sp);
              const shortLabel = sp.op === "gen_ai.invoke_agent"
                ? sp.name.replace("invoke_agent TraceForge Auditor ", "invoke_agent ")
                : sp.op === "gen_ai.execute_tool" && targetFile
                ? sp.tool_name || sp.name.replace("execute_tool ", "")
                : sp.name;
              const fileChip = targetFile ? `<span class="wf-file-chip">${esc(targetFile)}</span>` : "";
              return `
                <div class="wf-row" style="padding:4px 6px;cursor:default;">
                  <div class="wf-label">
                    <span class="wf-op-tag ${st.tag}">${esc(st.short)}</span>
                    <span class="wf-name" title="${esc(sp.name)}${targetFile ? ` (${esc(targetFile)})` : ""}">${esc(shortLabel)}</span>
                    ${fileChip}
                  </div>
                  <div class="wf-track">
                    <div class="wf-bar ${st.bar}" style="left:${sp.offset_pct}%;width:${sp.width_pct}%;"></div>
                  </div>
                  <div class="wf-dur">${sp.duration_ms.toFixed(0)}ms</div>
                </div>
              `;
            })
            .join("")}
        </div>
        <ul class="muted" style="margin:0;padding-left:18px;display:flex;flex-direction:column;gap:4px;">
          ${notes.map((n) => `<li>${esc(n)}</li>`).join("")}
        </ul>
      `;
    };

    beforeCol.innerHTML = renderMiniWf("BEFORE (BUGGY TRACE)", "pill-crimson", bTrace, bDetail);
    afterCol.innerHTML = renderMiniWf("AFTER (FIXED TRACE)", "pill-emerald", aTrace, aDetail);
  }

  function renderDashboardTab() {
    const d = state.dashboard;
    if (!d) return;

    const mBody = $("models-table").querySelector("tbody");
    mBody.innerHTML = (d.models || []).length
      ? d.models
          .map(
            (m) => `
          <tr>
            <td>${esc(m.model)}</td>
            <td>${formatInt(m.calls)}</td>
            <td>${Number(m.avg_latency_ms).toFixed(1)} ms</td>
            <td>${formatInt(m.input_tokens)}</td>
            <td>${formatInt(m.output_tokens)}</td>
            <td>${formatInt(m.cached_input_tokens)}</td>
            <td>${formatCost(m.cost_usd)}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="muted">No gen_ai.chat spans recorded yet.</td></tr>`;

    const tBody = $("tools-table").querySelector("tbody");
    tBody.innerHTML = (d.tools || []).length
      ? d.tools
          .map(
            (t) => `
          <tr>
            <td>${esc(t.tool_name)}</td>
            <td>${formatInt(t.calls)}</td>
            <td style="color:${t.errors > 0 ? "var(--crimson)" : "var(--emerald)"}">${formatInt(t.errors)}</td>
            <td>${Number(t.error_rate_pct).toFixed(1)}%</td>
            <td>${Number(t.avg_latency_ms).toFixed(1)} ms</td>
            <td>${Number(t.max_latency_ms).toFixed(1)} ms</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="muted">No gen_ai.execute_tool spans recorded yet.</td></tr>`;

    const eBody = $("events-table").querySelector("tbody");
    eBody.innerHTML = (d.recent_events || []).length
      ? d.recent_events
          .map(
            (ev) => `
          <tr>
            <td style="color:var(--crimson)">${esc(ev.exception_type)}</td>
            <td>${esc(ev.scenario || "-")} / ${esc(ev.mode || "-")}</td>
            <td>${esc((ev.trace_id || "").slice(0, 14))}</td>
            <td title="${esc(ev.exception_value)}">${esc(truncateClean(ev.exception_value, 140))}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">Zero Sentry exception events captured (all spans healthy).</td></tr>`;
  }

  function renderConversationsList() {
    const convs = (state.dashboard && state.dashboard.conversations) || [];
    const list = $("conv-list");
    if (!convs.length) {
      list.innerHTML = `<div class="empty-state">No conversations tracked yet.</div>`;
      $("conv-replay").innerHTML = `<div class="empty-state">Run any scenario to populate Conversations replay.</div>`;
      return;
    }
    if (!state.selectedConversationId || !convs.some((c) => c.conversation_id === state.selectedConversationId)) {
      const driftConv = convs.find((c) => c.conversation_id.includes("schema_drift-before"));
      state.selectedConversationId = (driftConv || convs[0]).conversation_id;
    }

    list.innerHTML = convs
      .map((c) => {
        const active = c.conversation_id === state.selectedConversationId ? "active" : "";
        return `
          <button class="trace-item ${active}" data-select-conv="${esc(c.conversation_id)}" type="button">
            <div class="trace-item-top">
              <span class="pill pill-violet">${esc(c.scenario || "session")}</span>
              <span class="pill pill-slate">${esc(c.modes || "")}</span>
            </div>
            <div class="trace-item-name">${esc(c.conversation_id)}</div>
            <div class="trace-item-meta">
              <span>${formatInt(c.total_tokens)} tok</span>
              <span>${formatCost(c.total_cost_usd)}</span>
            </div>
          </button>
        `;
      })
      .join("");

    renderConversationReplay();
  }

  async function renderConversationReplay() {
    const pane = $("conv-replay");
    const cid = state.selectedConversationId;
    if (!cid) return;
    const matching = state.traces.filter((t) => t.conversation_id === cid);
    if (!matching.length) {
      pane.innerHTML = `<div class="empty-state">No traces found for ${esc(cid)}.</div>`;
      return;
    }
    const detail = await apiFetch(`./api/traces/${encodeURIComponent(matching[0].trace_id)}?ai_only=true`);
    const summary = matching[0].run_summary;

    const contradictionHtml =
      summary && summary.hallucinated_approval
        ? `<div class="contradiction-alert">
             <strong>Contradiction Detected by Sentry Trace Audit:</strong>
             <code>gen_ai.execute_tool (verify_endpoint_contracts)</code> returned <strong>3 critical findings</strong> under key <code>"findings"</code>,
             but the downstream consumer read deprecated key <code>"vulnerabilities"</code> ([]), causing <code>gen_ai.chat</code> to approve a vulnerable release!
           </div>`
        : "";

    const turnsHtml = detail.spans
      .filter((s) => s.op === "gen_ai.chat" || s.op === "gen_ai.execute_tool")
      .map((s) => {
        const st = opStyle(s.op, s.status);
        const attrs = s.attributes || {};
        const bodyText =
          s.op === "gen_ai.chat"
            ? formatOtelMessagesPreview(attrs["gen_ai.output.messages"] || attrs["gen_ai.response.text"] || "")
            : String(attrs["gen_ai.tool.call.result"] || attrs["gen_ai.tool.output"] || "");
        let prettyBody = bodyText;
        if (s.op === "gen_ai.execute_tool") {
          try {
            prettyBody = JSON.stringify(JSON.parse(bodyText), null, 2);
          } catch {
            // keep plain text
          }
        }
        return `
          <div class="turn-card">
            <div class="turn-head">
              <div>
                <span class="wf-op-tag ${st.tag}">${esc(st.short)}</span>
                <strong style="margin-left:6px;">${esc(s.name)}</strong>
              </div>
              <span class="muted">${s.duration_ms.toFixed(1)} ms | ${formatInt(s.input_tokens)} in / ${formatInt(s.output_tokens)} out</span>
            </div>
            <pre class="code-block">${esc(truncateBlock(prettyBody, 1200))}</pre>
          </div>
        `;
      })
      .join("");

    pane.innerHTML = `
      <div class="pane-header" style="border-radius:var(--radius-sm);">
        <h3>Conversation: ${esc(cid)}</h3>
        <code class="trace-id-code">trace_id=${esc(matching[0].trace_id)}</code>
      </div>
      ${contradictionHtml}
      ${turnsHtml || `<div class="empty-state">No LLM or tool turns in this trace.</div>`}
    `;
  }

  async function selectTrace(traceId) {
    state.selectedTraceId = traceId;
    renderTraceList();
    try {
      const detail = await apiFetch(
        `./api/traces/${encodeURIComponent(traceId)}?ai_only=${state.aiSpansOnly ? "true" : "false"}`
      );
      state.selectedTraceDetail = detail;
      state.selectedSpanId = detail.spans.length ? detail.spans[0].span_id : null;
      renderWaterfall();
    } catch (err) {
      showBanner(`Failed to load trace ${traceId}: ${err.message}`, "err");
    }
  }

  async function refreshAll(preferredTraceId = null) {
    try {
      const [health, dashboard, tracesRes] = await Promise.all([
        apiFetch("./api/health"),
        apiFetch("./api/dashboard/ai-agents"),
        apiFetch("./api/traces?limit=60"),
      ]);
      state.health = health;
      state.dashboard = dashboard;
      state.traces = tracesRes.traces || [];

      $("sdk-version-badge").textContent = `sentry-sdk ${health.sentry_sdk_version}`;
      const provBadge = $("provider-mode-badge");
      if (provBadge) {
        const prov = (health.llm_provider || "deterministic").toLowerCase();
        provBadge.textContent =
          prov === "deterministic" || prov === "local-eval"
            ? "Deterministic Benchmark"
            : `Live LLM: ${prov}`;
      }
      updateDsnStatus(health.live_sentry);
      renderKPIs();
      renderScenarioCards();
      renderTraceList();
      renderDashboardTab();
      renderConversationsList();

      const nextId =
        preferredTraceId ||
        (state.selectedTraceId && state.traces.some((t) => t.trace_id === state.selectedTraceId)
          ? state.selectedTraceId
          : state.traces[0] && state.traces[0].trace_id);

      if (nextId) {
        await selectTrace(nextId);
      } else {
        state.selectedTraceDetail = null;
        renderWaterfall();
      }
      await renderCompareTab();
    } catch (err) {
      showBanner(`Telemetry sync error: ${err.message}`, "err");
    }
  }

  function switchTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.getAttribute("data-tab") === tabId;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `panel-${tabId}`);
    });
    if (tabId === "compare") renderCompareTab();
    if (tabId === "conversations") renderConversationReplay();
  }

  function bindEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    $("btn-run-benchmark").addEventListener("click", async () => {
      const btn = $("btn-run-benchmark");
      btn.disabled = true;
      btn.textContent = "Running 6 Instrumented Traces...";
      hideBanner();
      try {
        const res = await apiFetch("./api/benchmark/run", { method: "POST" });
        const lastTrace = res.scenarios && res.scenarios[0] && res.scenarios[0].before.trace_id;
        await refreshAll(lastTrace);
        showBanner("All 3 Before/After scenarios completed and verified via Sentry Envelope Relay.", "ok");
      } catch (err) {
        showBanner(`Benchmark failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Full 3-Scenario Benchmark";
      }
    });

    $("btn-clear-telemetry").addEventListener("click", async () => {
      await apiFetch("./api/telemetry/clear", { method: "POST" });
      state.selectedTraceId = null;
      state.selectedTraceDetail = null;
      state.selectedSpanId = null;
      await refreshAll();
      showBanner("Telemetry store cleared.", "ok");
    });

    $("dsn-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const dsn = $("dsn-input").value.trim();
      if (!dsn || !/^https?:\/\/[^@\s]+@[^/\s]+\/.*\d+\/?$/.test(dsn)) {
        showBanner("Invalid Sentry DSN format. Expected https://<publicKey>@<host>/<project_id>.", "err");
        return;
      }
      const btn = $("btn-connect-dsn");
      btn.disabled = true;
      btn.textContent = "Verifying...";
      hideBanner();
      try {
        const res = await apiFetch("./api/sentry/dsn", {
          method: "POST",
          body: JSON.stringify({ dsn, test_connection: true }),
        });
        updateDsnStatus(res.live_sentry);
        await refreshAll(res.verification_trace_id);
        const live = res.live_sentry || {};
        const httpOk = typeof live.last_http_status === "number" && live.last_http_status >= 200 && live.last_http_status < 300;
        if (Number(live.forwarded_count || 0) > 0 && httpOk && !live.last_error) {
          $("dsn-input").value = "";
          showBanner(
            `Live Sentry DSN verified (${live.masked_dsn}): HTTP ${live.last_http_status}, ${live.forwarded_count} envelope(s) forwarded.`,
            "ok"
          );
        } else {
          showBanner(
            `Live Sentry forwarding failed (HTTP ${live.last_http_status || 0}, forwarded=${live.forwarded_count || 0}): ${live.last_error || "No envelope acknowledged."}`,
            "err"
          );
        }
      } catch (err) {
        if (err && err.data && err.data.live_sentry) {
          updateDsnStatus(err.data.live_sentry);
        }
        showBanner(`DSN verification failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Connect & Verify";
      }
    });

    $("btn-disconnect-dsn").addEventListener("click", async () => {
      const res = await apiFetch("./api/sentry/dsn", {
        method: "POST",
        body: JSON.stringify({ dsn: "", test_connection: false }),
      });
      updateDsnStatus(res.live_sentry);
      showBanner("Switched to Local Sentry Envelope Relay only.", "ok");
    });

    $("toggle-ai-spans").addEventListener("change", (e) => {
      state.aiSpansOnly = e.target.checked;
      if (state.selectedTraceId) selectTrace(state.selectedTraceId);
    });

    document.body.addEventListener("click", async (e) => {
      const runBtn = e.target.closest("[data-run-sc]");
      if (runBtn) {
        const sc = runBtn.getAttribute("data-run-sc");
        const mode = runBtn.getAttribute("data-run-mode");
        runBtn.disabled = true;
        try {
          const res = await apiFetch("./api/agent/run", {
            method: "POST",
            body: JSON.stringify({ scenario: sc, mode }),
          });
          await refreshAll(res.trace_id);
          showBanner(`Executed ${sc} (${mode}) -> trace_id=${res.trace_id} (${res.duration_ms}ms, ${res.verdict})`, "ok");
        } catch (err) {
          showBanner(`Run failed: ${err.message}`, "err");
        } finally {
          runBtn.disabled = false;
        }
        return;
      }

      const jumpCmp = e.target.closest("[data-jump-compare]");
      if (jumpCmp) {
        state.compareScenario = jumpCmp.getAttribute("data-jump-compare");
        switchTab("compare");
        return;
      }

      const cmpBtn = e.target.closest("[data-compare]");
      if (cmpBtn) {
        state.compareScenario = cmpBtn.getAttribute("data-compare");
        renderCompareTab();
        return;
      }

      const trBtn = e.target.closest("[data-select-trace]");
      if (trBtn) {
        selectTrace(trBtn.getAttribute("data-select-trace"));
        return;
      }

      const spanRow = e.target.closest("[data-span-id]");
      if (spanRow) {
        state.selectedSpanId = spanRow.getAttribute("data-span-id");
        renderWaterfall();
        return;
      }

      const convBtn = e.target.closest("[data-select-conv]");
      if (convBtn) {
        state.selectedConversationId = convBtn.getAttribute("data-select-conv");
        renderConversationsList();
      }
    });
  }

  bindEvents();
  refreshAll();
})();
