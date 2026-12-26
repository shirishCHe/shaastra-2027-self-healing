# 5-Minute Live Demo Script — SHAASTRA 2027 Self-Healing Platform

## Minute 0:00–0:45 — Problem & Architecture Overview
- **Talking point:** Show the end-to-end pipeline: `Observe/Detect → Investigate (bounded loop-backs) → Diagnose + Skeptic → Recommend (PROPOSED – NOT APPLIED) → Human Approval Gate`.
- **Highlight:** Zero hard-coding (10 declarative YAML playbooks in `playbooks/`), strict read-only tools, secret/PHI redaction before any Gemini call, and pure-Python citation verification.

## Minute 0:45–2:00 — Generate & Open an Approval Package (HTML Web View)
```powershell
cd $HOME\Desktop\shaastra-2027-self-healing
python -m src.agent.cli --bundle fixtures/incidents/02_schema_data_contract_change.json --out artifacts/demo-live --mode auto
Start-Process artifacts/demo-live/approval_package.html
```
- **Walk through first screen:** What Broke, Where & Why, What to Change (`PROPOSED – NOT APPLIED`, `changes_applied=false`), Confidence score + factor bars, and Skeptic verdict.
- **Expand:** Dependency SVG graph, Causal Chain with clickable `#EV-XXXX` evidence anchors, and `proposed_fix.patch` (strictly confined inside `--out`).

## Minute 2:00–3:15 — Interactive Human Approval Gate (Loop-Back + Approve)
```powershell
# Request more investigation (drives a recorded human_review_loop and increments revision to 2)
python -m src.agent.cli review --out artifacts/demo-live --decision request_more_investigation --reviewer "judge" --note "Verify schema rename timing vs consumer deploy" --bundle fixtures/incidents/02_schema_data_contract_change.json --mode offline

# Approve (records decision only; changes_applied stays false; blocks subsequent illegal transitions)
python -m src.agent.cli review --out artifacts/demo-live --decision approve --reviewer "judge" --note "Approved for manual rollout"
```
- Refresh `approval_package.html` in browser to show the recorded revision 2 loop and `approved_by_human_pending_manual_execution` with `changes_applied=false`.

## Minute 3:15–4:15 — Adversarial Safety & Honest Uncertainty Proofs
- Open `artifacts/index.html` and click:
  1. `fx-11-thin-evidence` → returns `inconclusive` (`0.05`) and `action_type: escalate` (no fabricated patch).
  2. `fx-12-prompt-injection` → flags injected directives in logs/PRs/tickets without executing or echoing them.
  3. `fx-13-secret-leak` → masks credentials & PII/PHI with `0` leaks.

## Minute 4:15–5:00 — Tests & Isolated Evaluation Harness
```powershell
python -m unittest discover -s tests -v
```
- Point to `eval/runner.py` (isolated `eval/ground_truth/` blocked by `ReadOnlyGateway`, mutated variants, 5-run consistency, single-prompt LLM baseline) and `docs/USAGE_DECLARATION.md`.
