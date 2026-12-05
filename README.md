# Fortryx Threat Atlas

A live world map of cyberattacks, data breaches, technical outages and aviation disruptions, published at **https://atlas.fortryx.io**.

This repository is the website's source. It's updated three times a day by the Fortryx Threat Atlas refresh, so please don't edit `incidents.json`, `cves.json` or `index.html` by hand; changes here are overwritten on the next update.

- `index.html` – the page
- `incidents.json` – live incidents
- `archive.json` – historical incidents
- `cves.json` – CISA Known Exploited Vulnerabilities, linked to incidents
- `world-110m.json`, `fortryx-logo.png`, `thumb.png` – map outlines, logo and link-preview image
- `CNAME` – the custom domain for GitHub Pages
- `auto/` – automated feed signals, refreshed every 20 minutes by the **Live signals** GitHub Action (`.github/workflows/live-signals.yml`, fetcher in `ops/live_signals.py`). Raw provider-status, FAA, CISA KEV and headline data: signals, not verified incidents. Nothing here feeds the map or any count on the page.

Data is compiled from public reporting; every incident links to its sources. © Fortryx.
