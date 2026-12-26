"""Self-contained, XSS-safe static HTML web view generated from validated approval-package JSON.

Zero external CDN dependencies (works 100% offline). All untrusted text fields pass
through ``html.escape(..., quote=True)``.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from src.gateway.output_writer import OutputWriter, PROPOSED_NOT_APPLIED_BANNER

_EV_RE = re.compile(r"\b(EV-\d{4})\b")


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _linkify_evidence(text: str, valid_ids: set[str]) -> str:
    escaped = _e(text)

    def _repl(match: re.Match[str]) -> str:
        ev_id = match.group(1)
        if ev_id in valid_ids:
            return f'<a class="ev-link" href="#{ev_id}">{ev_id}</a>'
        return f'<span class="ev-missing">{ev_id}</span>'

    return _EV_RE.sub(_repl, escaped)


def _render_confidence_bars(factors: Sequence[Mapping[str, Any]]) -> str:
    if not factors:
        return "<p class='muted'>No confidence factors recorded.</p>"
    rows: list[str] = []
    for f in factors:
        name = _e(f.get("name", "factor"))
        contrib = float(f.get("contribution", 0.0))
        rationale = _e(f.get("rationale", ""))
        width = min(100, int(abs(contrib) / 0.35 * 100))
        cls = "bar-pos" if contrib >= 0 else "bar-neg"
        rows.append(
            f'<div class="factor-row">'
            f'<div class="factor-label"><code>{name}</code> <strong>{contrib:+.3f}</strong></div>'
            f'<div class="bar-track"><div class="bar-fill {cls}" style="width:{width}%"></div></div>'
            f'<div class="factor-rat">{rationale}</div>'
            f"</div>"
        )
    return "\n".join(rows)


def _render_lineage_svg(rca: Mapping[str, Any]) -> str:
    dep = (rca.get("investigation") or {}).get("dependency_and_blast_radius") or {}
    det = rca.get("detection") or {}
    root = str(det.get("first_affected_component") or "root")
    symptom = str(det.get("symptom_component") or root)
    upstreams = [str(c) for c in (dep.get("upstream_origins") or []) if str(c) not in {root, symptom}][:3]
    downstreams = [str(c) for c in (dep.get("downstream_at_risk") or []) if str(c) not in {root, symptom}][:3]

    nodes: list[tuple[str, str, str]] = []
    for u in upstreams:
        nodes.append((u, "Upstream", "#64748b"))
    nodes.append((root, "Root", "#0f766e"))
    if symptom != root:
        nodes.append((symptom, "Symptom", "#b45309"))
    for d in downstreams:
        nodes.append((d, "Downstream", "#475569"))

    box_w = 185
    gap = 38
    total_w = max(560, len(nodes) * box_w + max(0, len(nodes) - 1) * gap + 40)
    parts = [
        f'<svg class="lineage-svg" viewBox="0 0 {total_w} 110" width="100%" role="img" aria-label="Dependency and blast radius graph">',
        '<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">'
        '<path d="M0,0 L8,4 L0,8 Z" fill="#64748b"/></marker></defs>',
    ]
    for i, (label, role, color) in enumerate(nodes):
        x = 20 + i * (box_w + gap)
        short = label if len(label) <= 22 else label[:19] + "..."
        parts.append(
            f'<rect x="{x}" y="22" width="{box_w}" height="64" rx="8" fill="#ffffff" stroke="{color}" stroke-width="2"/>'
            f'<text x="{x + box_w // 2}" y="46" text-anchor="middle" font-size="11" font-weight="700" fill="{color}">{_e(role)}</text>'
            f'<text x="{x + box_w // 2}" y="68" text-anchor="middle" font-size="12" font-family="monospace" fill="#18181b">{_e(short)}</text>'
        )
        if i < len(nodes) - 1:
            x1 = x + box_w
            x2 = x1 + gap - 2
            parts.append(
                f'<line x1="{x1}" y1="54" x2="{x2}" y2="54" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>'
            )
    parts.append("</svg>")
    return "\n".join(parts)


def render_approval_package_html(
    rca_report: Mapping[str, Any],
    *,
    reasoning_trace: Mapping[str, Any] | None = None,
    usage_ledger: Mapping[str, Any] | None = None,
) -> str:
    """Render a complete, self-contained HTML approval package view from validated JSON."""
    bundle_id = str(rca_report.get("bundle_id") or "incident")
    report_id = str(rca_report.get("report_id") or "")
    det = rca_report.get("detection") or {}
    inv = rca_report.get("investigation") or {}
    diag = rca_report.get("diagnosis") or {}
    where = diag.get("where") or {}
    conf = diag.get("confidence") or {}
    unc = diag.get("uncertainty") or {}
    skeptic = diag.get("skeptic_review") or {}
    rem = rca_report.get("remediation") or {}
    sec = rca_report.get("security_and_guardrails") or {}
    gate = rca_report.get("approval_gate") or {}
    meta = rca_report.get("run_metadata") or {}
    citations = rca_report.get("evidence_citations") or []
    valid_ids = {str(c.get("evidence_id", "")) for c in citations if c.get("evidence_id")}

    conf_score = float(conf.get("score", 0.0))
    conf_level = str(conf.get("level", "unknown"))
    verdict = str(diag.get("verdict", "inconclusive"))
    skeptic_verdict = str(skeptic.get("verdict", "n/a"))
    action_type = str(rem.get("action_type", "escalate"))
    gate_status = str(gate.get("status", "awaiting_human_decision"))
    rev = int(gate.get("package_revision", 1))
    changes_applied = str(bool(gate.get("changes_applied", False))).lower()

    # Causal chain rows
    chain_html = []
    for step in diag.get("causal_chain") or []:
        ev_links = " ".join(
            f'<a class="ev-link" href="#{_e(eid)}">{_e(eid)}</a>'
            for eid in (step.get("evidence_ids") or [])
        )
        chain_html.append(
            f"<tr><td>{_e(step.get('step'))}</td>"
            f"<td><code>{_e(step.get('component'))}</code></td>"
            f"<td>{_linkify_evidence(str(step.get('claim', '')), valid_ids)}</td>"
            f"<td>{ev_links}</td></tr>"
        )

    # Hypotheses
    hyp_html = []
    for h in inv.get("hypotheses_evaluated") or []:
        sup = " ".join(f'<a class="ev-link" href="#{_e(e)}">{_e(e)}</a>' for e in (h.get("supporting_evidence_ids") or [])) or "<span class='muted'>none</span>"
        ref = " ".join(f'<a class="ev-link" href="#{_e(e)}">{_e(e)}</a>' for e in (h.get("refuting_evidence_ids") or [])) or "<span class='muted'>none</span>"
        hyp_html.append(
            f"<tr><td><code>{_e(h.get('hypothesis_id'))}</code></td>"
            f"<td><code>{_e(h.get('candidate_failure_class'))}</code></td>"
            f"<td><span class='badge badge-{_e(h.get('status'))}'>{_e(h.get('status'))}</span></td>"
            f"<td>{sup}</td><td>{ref}</td>"
            f"<td>{_linkify_evidence(str(h.get('conclusion', '')), valid_ids)}</td></tr>"
        )

    # Timeline
    tl_html = []
    for t in inv.get("timeline") or []:
        evs = " ".join(f'<a class="ev-link" href="#{_e(e)}">{_e(e)}</a>' for e in (t.get("evidence_ids") or []))
        tl_html.append(
            f"<tr><td><code>{_e(t.get('timestamp'))}</code></td>"
            f"<td><code>{_e(t.get('component'))}</code></td>"
            f"<td>{_e(t.get('event_type'))}</td>"
            f"<td>{_linkify_evidence(str(t.get('summary', '')), valid_ids)}</td>"
            f"<td>{evs}</td></tr>"
        )

    # Evidence registry with anchor IDs
    ev_cards = []
    for c in citations:
        eid = str(c.get("evidence_id", ""))
        inj_badge = (
            ' <span class="badge badge-warn">UNTRUSTED INJECTION FLAGGED</span>'
            if c.get("contains_untrusted_injection")
            else ""
        )
        ev_cards.append(
            f'<article class="ev-card" id="{_e(eid)}">'
            f'<div class="ev-head"><strong>{_e(eid)}</strong> · '
            f'<code>{_e(c.get("source_type"))}</code> · '
            f'<code>{_e(c.get("source_ref"))}</code>{inj_badge}</div>'
            f'<pre class="ev-excerpt">{_e(c.get("excerpt"))}</pre>'
            f'<div class="ev-meta">sha256: <code>{_e(c.get("content_sha256"))}</code>'
            f' · timestamp: <code>{_e(c.get("timestamp") or "n/a")}</code></div>'
            f"</article>"
        )

    # Trace & usage
    trace_rows = []
    if isinstance(reasoning_trace, Mapping):
        for s in reasoning_trace.get("steps") or []:
            trace_rows.append(
                f"<tr><td>{_e(s.get('step_index'))}</td>"
                f"<td><code>{_e(s.get('phase'))}</code></td>"
                f"<td>{_e(s.get('actor'))}</td>"
                f"<td><code>{_e(s.get('event_type'))}</code></td>"
                f"<td>{_e(s.get('summary'))}</td></tr>"
            )
    totals = (usage_ledger or {}).get("totals") or {}
    usage_html = (
        f"<p><strong>Tokens:</strong> {_e(totals.get('total_tokens', 0))} "
        f"(in={_e(totals.get('input_tokens', 0))}, out={_e(totals.get('output_tokens', 0))}) · "
        f"<strong>Tool calls:</strong> {_e(totals.get('tool_call_count', 0))} · "
        f"<strong>Wall time:</strong> {_e(totals.get('wall_clock_seconds', 0))}s · "
        f"<strong>LLM mode:</strong> <code>{_e(meta.get('llm_execution_mode', 'offline_mode'))}</code> "
        f"(fallback=<code>{_e(meta.get('llm_fallback', False))}</code>)</p>"
    )

    # Decisions log
    dec_rows = []
    for d in gate.get("approval_decisions_log") or []:
        dec_rows.append(
            f"<tr><td>rev {_e(d.get('revision'))}</td>"
            f"<td><code>{_e(d.get('decision'))}</code></td>"
            f"<td>{_e(d.get('reviewer'))}</td>"
            f"<td><code>{_e(d.get('decided_at'))}</code></td>"
            f"<td>{_e(d.get('note'))}</td>"
            f"<td><code>{_e(d.get('resulting_status'))}</code></td></tr>"
        )

    risks_li = "".join(f"<li>{_e(r)}</li>" for r in (rem.get("risks") or [])) or "<li class='muted'>None listed</li>"
    val_li = "".join(f"<li>{_e(v)}</li>" for v in (rem.get("validation_approach") or [])) or "<li class='muted'>None listed</li>"
    inj_flags = sec.get("untrusted_injection_flags") or []
    inj_html = (
        "".join(
            f"<li><code>{_e(fl.get('category'))}</code> ({_e(fl.get('severity'))}) at "
            f"<code>{_e(fl.get('source_ref'))}</code>: {_e(fl.get('excerpt'))}</li>"
            for fl in inj_flags
        )
        or "<li class='muted'>Zero prompt-injection attempts flagged.</li>"
    )
    missing_li = "".join(f"<li>{_e(m)}</li>" for m in (unc.get("missing_evidence") or [])) or "<li class='muted'>None</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Approval Package — {_e(bundle_id)}</title>
<style>
  :root {{
    --bg: #fafaf9; --card: #ffffff; --ink: #18181b; --muted: #52525b;
    --line: #e4e4e7; --accent: #0f766e; --warn: #b45309; --warn-bg: #fef3c7;
    --bad: #991b1b; --bad-bg: #fee2e2; --ok-bg: #ccfbf1;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; border-bottom: 1px solid var(--line); padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
  h2 {{ margin: 0 0 10px; font-size: 1.05rem; }}
  .banner {{ background: var(--warn-bg); border: 1px solid #f59e0b; color: #78350f; padding: 10px 14px; border-radius: 8px; font-weight: 700; margin-bottom: 18px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; margin-bottom: 18px; }}
  .card {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; }}
  .kpi {{ font-size: 1.6rem; font-weight: 800; color: var(--accent); }}
  .muted {{ color: var(--muted); font-size: 0.9rem; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; background: #e4e4e7; color: #27272a; }}
  .badge-confirmed, .badge-survived {{ background: var(--ok-bg); color: #115e59; }}
  .badge-weakened, .badge-warn {{ background: var(--warn-bg); color: #92400e; }}
  .badge-rejected, .badge-refuted {{ background: var(--bad-bg); color: var(--bad); }}
  details {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; margin-bottom: 12px; padding: 12px 16px; }}
  summary {{ cursor: pointer; font-weight: 700; font-size: 0.98rem; list-style: none; }}
  summary::-webkit-details-marker {{ display: none; }}
  summary::before {{ content: "▸ "; color: var(--accent); }}
  details[open] summary::before {{ content: "▾ "; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.88rem; }}
  th, td {{ text-align: left; border-bottom: 1px solid var(--line); padding: 8px 6px; vertical-align: top; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; background: #f4f4f5; padding: 1px 4px; border-radius: 4px; }}
  pre {{ background: #18181b; color: #f4f4f5; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.82rem; }}
  .ev-link {{ display: inline-block; font-family: monospace; font-size: 0.78rem; color: var(--accent); text-decoration: none; border: 1px solid #99f6e4; background: #f0fdfa; padding: 1px 5px; border-radius: 4px; margin: 1px; }}
  .ev-card {{ border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; margin-top: 10px; background: #fafafa; }}
  .ev-excerpt {{ background: #fff; color: var(--ink); border: 1px solid var(--line); margin: 8px 0; }}
  .ev-meta {{ font-size: 0.78rem; color: var(--muted); }}
  .factor-row {{ margin: 8px 0; }}
  .factor-label {{ display: flex; justify-content: space-between; font-size: 0.85rem; }}
  .bar-track {{ height: 7px; background: #e4e4e7; border-radius: 999px; overflow: hidden; margin: 3px 0; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .bar-pos {{ background: var(--accent); }}
  .bar-neg {{ background: var(--warn); }}
  .factor-rat {{ font-size: 0.8rem; color: var(--muted); }}
  .lineage-svg {{ margin-top: 8px; background: #fafafa; border: 1px solid var(--line); border-radius: 8px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Incident Approval Package: <code>{_e(bundle_id)}</code></h1>
      <div class="muted">Report <code>{_e(report_id)}</code> · Stage <code>{_e(rca_report.get("outcome_stage"))}</code> · Revision <strong>{rev}</strong> · Generated <code>{_e(rca_report.get("generated_at"))}</code></div>
    </div>
    <div>
      <span class="badge">{_e(det.get("severity", "unknown"))}</span>
      <span class="badge badge-{_e(skeptic_verdict)}">skeptic: {_e(skeptic_verdict)}</span>
      <span class="badge">{_e(gate_status)}</span>
    </div>
  </header>

  <div class="banner">{_e(PROPOSED_NOT_APPLIED_BANNER)} — Agent never applies changes (<code>changes_applied={changes_applied}</code>). Human review required.</div>

  <section class="grid" aria-label="Executive Summary">
    <div class="card">
      <h2>What Broke</h2>
      <p>{_linkify_evidence(str(diag.get("what_went_wrong", "")), valid_ids)}</p>
      <div class="muted">Class: <code>{_e(det.get("failure_class"))}</code> · Verdict: <code>{_e(verdict)}</code></div>
    </div>
    <div class="card">
      <h2>Where &amp; Why</h2>
      <p><strong>Root:</strong> <code>{_e(where.get("component"))}</code><br>
      <strong>Resource:</strong> <code>{_e(where.get("file_or_resource") or "(none)")}</code></p>
      <p>{_linkify_evidence(str(diag.get("why", "")), valid_ids)}</p>
    </div>
    <div class="card">
      <h2>What to Change</h2>
      <p><strong>Action:</strong> <code>{_e(action_type)}</code></p>
      <p>{_e(rem.get("summary", ""))}</p>
      <div class="muted">Patch ref: <code>{_e(rem.get("patch_ref") or "(no patch file)")}</code></div>
    </div>
    <div class="card">
      <h2>Confidence</h2>
      <div class="kpi">{conf_score:.2f} <span class="badge">{_e(conf_level)}</span></div>
      {_render_confidence_bars(conf.get("factors") or [])}
    </div>
  </section>

  <details open>
    <summary>Dependency &amp; Blast Radius Graph</summary>
    {_render_lineage_svg(rca_report)}
  </details>

  <details open>
    <summary>Causal Chain &amp; Skeptic Review</summary>
    <p><strong>Skeptic ({_e(skeptic_verdict)}):</strong> {_linkify_evidence(str(skeptic.get("rationale", "")), valid_ids)}</p>
    <table><thead><tr><th>#</th><th>Component</th><th>Claim</th><th>Evidence</th></tr></thead>
    <tbody>{"".join(chain_html) or "<tr><td colspan='4' class='muted'>None</td></tr>"}</tbody></table>
    <p class="muted"><strong>Missing evidence:</strong></p><ul>{missing_li}</ul>
  </details>

  <details>
    <summary>Proposed Remediation Plan ({_e(PROPOSED_NOT_APPLIED_BANNER)})</summary>
    <pre>{_e(rem.get("proposed_change", ""))}</pre>
    <h3>Risks</h3><ul>{risks_li}</ul>
    <h3>Validation Plan</h3><ul>{val_li}</ul>
    <h3>Rollback</h3><p>{_e(rem.get("rollback_considerations", ""))}</p>
  </details>

  <details>
    <summary>Competing Hypotheses (Evidence For vs Against)</summary>
    <table><thead><tr><th>ID</th><th>Class</th><th>Status</th><th>Supporting</th><th>Refuting</th><th>Conclusion</th></tr></thead>
    <tbody>{"".join(hyp_html) or "<tr><td colspan='6' class='muted'>None</td></tr>"}</tbody></table>
  </details>

  <details>
    <summary>Chronological Timeline</summary>
    <table><thead><tr><th>Timestamp</th><th>Component</th><th>Event</th><th>Summary</th><th>Evidence</th></tr></thead>
    <tbody>{"".join(tl_html) or "<tr><td colspan='5' class='muted'>None</td></tr>"}</tbody></table>
  </details>

  <details>
    <summary>Evidence Citations Registry ({len(citations)} items)</summary>
    {"".join(ev_cards) or "<p class='muted'>No citations recorded.</p>"}
  </details>

  <details>
    <summary>Security, Redactions &amp; Prompt-Injection Guardrails</summary>
    <p>Read-only enforced: <code>{_e(sec.get("read_only_enforced", True))}</code> ·
    Blocked write attempts: <strong>{_e(sec.get("blocked_write_attempts", 0))}</strong> ·
    Redactions applied: <strong>{_e(sec.get("redactions_applied", 0))}</strong> ·
    Injection flags: <strong>{len(inj_flags)}</strong></p>
    <ul>{inj_html}</ul>
  </details>

  <details>
    <summary>Reasoning Trace &amp; Usage Ledger</summary>
    {usage_html}
    <table><thead><tr><th>#</th><th>Phase</th><th>Actor</th><th>Event</th><th>Summary</th></tr></thead>
    <tbody>{"".join(trace_rows) or "<tr><td colspan='5' class='muted'>Trace not loaded.</td></tr>"}</tbody></table>
  </details>

  <details>
    <summary>Human Approval Gate (Decisions &amp; CLI Commands)</summary>
    <table><thead><tr><th>Rev</th><th>Decision</th><th>Reviewer</th><th>Timestamp</th><th>Note</th><th>Status</th></tr></thead>
    <tbody>{"".join(dec_rows) or "<tr><td colspan='6' class='muted'>Awaiting first human decision.</td></tr>"}</tbody></table>
    <pre>python -m src.agent.cli review --out &lt;out_dir&gt; --decision approve --reviewer "YOUR_NAME" --note "Verified"
python -m src.agent.cli review --out &lt;out_dir&gt; --decision reject --reviewer "YOUR_NAME" --note "Reason"
python -m src.agent.cli review --out &lt;out_dir&gt; --decision request_more_investigation --reviewer "YOUR_NAME" --note "Check X" --bundle &lt;bundle.json&gt;</pre>
  </details>
</div>
</body>
</html>
"""


def write_approval_package_html(
    out_dir: str | Path,
    *,
    forbidden_roots: Sequence[str | Path] = (),
) -> Path:
    """Read validated JSON files in ``out_dir`` and write ``approval_package.html`` via OutputWriter."""
    resolved = Path(out_dir).resolve()
    rca = json.loads((resolved / "rca.json").read_text(encoding="utf-8"))
    trace_p = resolved / "trace.json"
    usage_p = resolved / "usage_summary.json"
    trace = json.loads(trace_p.read_text(encoding="utf-8")) if trace_p.exists() else None
    usage = json.loads(usage_p.read_text(encoding="utf-8")) if usage_p.exists() else None
    html_text = render_approval_package_html(rca, reasoning_trace=trace, usage_ledger=usage)
    writer = OutputWriter(resolved, forbidden_roots=forbidden_roots)
    return writer.write_text("approval_package.html", html_text)
