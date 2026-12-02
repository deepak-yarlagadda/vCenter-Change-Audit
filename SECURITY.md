# Security policy

## Reporting a vulnerability
Please **do not open a public issue** for security problems. Use GitHub's
[private vulnerability reporting](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
("Security" tab → "Report a vulnerability") with a description, impact and steps to reproduce.
You should receive a response within a few business days.

## Deployment recommendations
- Run behind HTTPS (reverse proxy) and bind the container to `127.0.0.1`.
- Use a dedicated vCenter account with the **Read-only** role only.
- Set `AUDIT_SECRET_KEY` in `.env` (not stored in the data volume) and back it up securely.
- Prefer SAML SSO with an administrator group; keep the local administrator password long and private.
- Restrict access to the API token; regenerate it if it leaks (Settings → Accounts & access).
