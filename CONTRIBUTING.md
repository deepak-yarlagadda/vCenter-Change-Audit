# Contributing

Thanks for helping improve vCenter Change Audit!

## Development setup
```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest
DEMO_MODE=true CONFIG_FILE=/dev/null DATA_DIR=./data uvicorn app.main:app --reload --port 8080
```
Demo mode seeds synthetic events, so you can work on the UI without a vCenter.

## Guidelines
- Open an issue first for larger changes so the approach can be discussed.
- Keep pull requests focused; include tests for new behaviour (`tests/`). The suite uses real pyVmomi data objects and a
  signed-SAML test IdP, so no vCenter or identity provider is needed.
- Never commit secrets, real host names, user names or customer data. Use `example.com` and `CORP\user` in examples.
- The app never writes to vCenter. Keep the required vCenter role at **Read-only**.
- UI text: short, plain language; times are shown in the configured time zone.

## Reporting bugs
Include the app version, vCenter version, the relevant log lines (`docker compose logs vcenter-change-audit`, with
host names and user names redacted) and the steps to reproduce.
