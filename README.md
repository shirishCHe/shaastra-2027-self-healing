# SHAASTRA 2027 — Self-Healing Incident Intelligence Platform

**Team Logix:** Shirish Chaturvedi (Lead) · Thikkavaram Hema Shourya

An evidence-grounded, strictly read-only Incident Intelligence & Human-in-the-Loop Approval Package platform (`Observe/Detect → Investigate → Diagnose + Skeptic → Recommend → Human Approval Gate`).

---

## 1. One-Command Setup

Requires **Python 3.11+**.

```powershell
pip install -r requirements.txt
```

*(Optional for live Gemini reasoning: set `$env:GEMINI_API_KEY = "<your-key>"`. Never commit or log keys. Without a key, `--mode auto` falls back cleanly to the deterministic offline engine.)*

---

## 2. Run Any Incident Bundle & Open the HTML Approval Package

```powershell
python -m src.agent.cli --bundle fixtures/incidents/02_schema_data_contract_change.json --out artifacts/demo-fx02 --mode offline
Start-Process artifacts/demo-fx02/approval_package.html
```

Outputs written strictly inside `--out` (never modifying target repositories):
- `rca.json` — schema-validated Level 02 approval package (`contracts/rca_report.schema.json`)
- `summary.md` — concise Markdown executive brief
- `approval_package.html` — self-contained, zero-CDN, XSS-safe interactive web view
- `trace.json` — full phase, tool-call, loop-back, and skeptic trace (`contracts/reasoning_trace.schema.json`)
- `usage_summary.json` — per-incident model, token, tool-call, and latency ledger (`contracts/usage_ledger.schema.json`)
- `proposed_fix.patch` — minimal patch explicitly labelled `PROPOSED – NOT APPLIED` (omitted on false alarms and inconclusive/escalate cases)

---

## 3. Human Approval Gate Commands

```powershell
# Approve (records decision only; changes_applied stays false)
python -m src.agent.cli review --out artifacts/demo-fx02 --decision approve --reviewer "alice" --note "Verified in staging"

# Reject (records rejection and halts)
python -m src.agent.cli review --out artifacts/demo-fx02 --decision reject --reviewer "bob" --note "Wait for upstream team"

# Request more investigation (sanitizes note, records human_review_loop, increments revision, returns to awaiting_human_decision)
python -m src.agent.cli review --out artifacts/demo-fx02 --decision request_more_investigation --reviewer "carol" --note "Check schema timing" --bundle fixtures/incidents/02_schema_data_contract_change.json --mode offline
```

---

## 4. Batch Runner, Declarative Playbooks & Evaluation

```powershell
# Regenerate approval packages, HTML views, traces, and aggregate usage ledger for all 13 practice incidents
python scripts/run_round2.py --mode offline --fixed-timestamp 2026-12-27T00:00:00Z

# Run the full unit test suite
python -m unittest discover -s tests -v

# Run the isolated evaluation harness (dev, mutated_dev, held_out)
python -m eval.runner --splits dev mutated_dev held_out --mode offline --consistency-runs 5
```

- **Adding a new failure class:** Drop a new `*.yaml` file matching [`contracts/playbook.schema.json`](contracts/playbook.schema.json) into [`playbooks/`](playbooks/). `PlaybookRegistry` auto-loads and validates it at startup with **zero Python or agent code changes**.

---

## 5. Key Deliverables & Attribution
- **Design Document:** [`docs/architecture.md`](docs/architecture.md)
- **Usage Declaration:** [`docs/USAGE_DECLARATION.md`](docs/USAGE_DECLARATION.md)
- **5-Minute Demo Script:** [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md)
- **Practice Artifacts Index:** [`artifacts/index.html`](artifacts/index.html) & [`artifacts/usage_summary.json`](artifacts/usage_summary.json)
- **License & Third-Party Attribution:** [`LICENSE`](LICENSE) (MIT) · [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)
