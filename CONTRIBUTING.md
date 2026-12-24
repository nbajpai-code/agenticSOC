# Contributing to `agenticSOC`

Thank you for your interest in contributing to **agenticSOC**! Whether you want to add a SIEM/SOAR connector, expand the triage evaluation corpus, improve MITRE ATT&CK rules, or harden agent prompts, PRs and issues are very welcome.

## Development Setup

```bash
git clone https://github.com/nbajpai-code/agenticSOC.git
cd agenticSOC
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest
```

## Running Tests & Triage Benchmarks

```bash
# Run unit & workflow tests (no API key required)
PYTHONPATH=. pytest -v

# Run the offline triage benchmark suite
python3 evals/run_triage_eval.py
```

## Contribution Workflow

1. Check open [Issues](https://github.com/nbajpai-code/agenticSOC/issues) (look for `good first issue` or `help wanted`) or open a new issue to discuss your proposal.
2. Create a feature branch (`git checkout -b feat/your-feature`).
3. Keep changes focused and add unit tests under `tests/`.
4. Ensure `PYTHONPATH=. pytest -v` passes before opening a Pull Request.
5. Never commit real API keys, live SIEM credentials, or proprietary log data.
