# Branding

Upload your logo in the app: **Settings → General → Logo**. That's the easiest way, and the logo is stored in the app's data volume.

Alternatively put a file here (this folder is mounted read-only at `/branding`). The first match wins:

- `logo.svg` (preferred for the dashboard)
- `logo.png` (also embedded inline in emails; many mail clients don't show SVG)
- `logo.jpg` / `logo.webp`

The logo sits on the brand-colored header bar (set it in **Settings → General → Brand color**), so a white or light version works best, about 26 px tall. A logo uploaded in the app takes precedence over this folder.

If no logo is present, the header shows the organization name from Settings, or the dashboard title.
