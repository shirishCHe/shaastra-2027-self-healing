# Third-Party Licenses & Attribution

This repository uses only compatibly licensed libraries and standard runtime components:

| Component | Version / Scope | License | Purpose |
|---|---|---|---|
| **Python Standard Library** (`argparse`, `dataclasses`, `hashlib`, `html`, `http`, `json`, `pathlib`, `re`, `tempfile`, `threading`, `unittest`, `urllib.request`) | Python 3.11+ | PSF License Version 2 | Core orchestrator, read-only gateway, redactor, injection guard, schema validator, HTML renderer, REST client, and test suite. |
| **PyYAML** (`yaml`) | `>=6.0.1` | MIT License | Loading `config/run.yaml` and declarative `playbooks/*.yaml` files. |
| **Google Gemini REST API** (`generativelanguage.googleapis.com`) | `gemini-3.5-flash-lite` (via stdlib `urllib.request`, no third-party SDK required) | Google API Terms of Service | Optional live LLM diagnosis adjudication, skeptic falsification review, and single-prompt baseline comparison (when `GEMINI_API_KEY` is configured). |
