# Changelog

## 1.0.0 - initial public release
- Collects VM create / clone / deploy / register / delete, CPU / memory / disk changes and snapshot operations from vCenter 7, 8 and 9
- Full VM configuration before and after every change; increases (blue) and decreases (red) highlighted
- Multiple vCenters, collected in parallel, with per-vCenter status and filters
- Dashboard with instant search, calendar-month ranges, custom date/time ranges, charts, dark mode
- PDF / Excel / CSV downloads (current view or a single vCenter)
- Scheduled email reports (daily / weekdays / weekly / monthly / cron; previous week / month / 3 months)
- Everything configurable in the web UI: vCenters, credentials, SMTP, reports, collection, branding, sign-in
- Local login, SAML 2.0 SSO (with IdP attribute presets and a test mode) or reverse-proxy header
- Encrypted credential storage, CSRF protection, recovery CLI, REST API with token auth
