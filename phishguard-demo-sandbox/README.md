# PhishGuard Demo Sandbox

This is a **shareable demo page** you can host on **GitHub Pages** to showcase how PhishGuard-style email risk scoring works — without using real emails.

## What it includes
- Inbox-style list of sample emails (legit + phishing)
- Click an email to see an **explainable risk score** and key factors
- Add your own anonymized sample email via the “Add custom email” button

## Run locally
Just open `index.html` using a local server (recommended):
```bash
python3 -m http.server 8000
```
Then visit: http://localhost:8000

## Host on GitHub Pages (recommended)
1. Copy this folder into your repo as `docs/`
2. Commit and push
3. GitHub → **Settings** → **Pages**
4. Source: **Deploy from a branch**
5. Branch: `main` • Folder: `/docs`
6. Save — your page will appear at:
`https://<username>.github.io/<repo>/`

## Notes
The scoring here is a simplified demo intended for showcasing the UI and logic flow.