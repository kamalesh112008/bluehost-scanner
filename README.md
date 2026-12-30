# BLUEHOST SCANNER

A full-stack cybersecurity dashboard for demo analysis of phishing URLs, suspicious emails, uploaded files, and network CSV data. Includes scan history, alerts, threat explanations, and PDF reports.

## Run locally

Requirements: Node.js 22.12 or newer and npm.

```bash
npm install
cp .env.example .env
npm run dev
```

Open the local URL printed in the terminal. The SQLite database is created automatically in `instance/`.

## Deploy free on Render

This repository includes `render.yaml`. After uploading the full project to GitHub, open [Render](https://render.com), connect GitHub, select this repository, and deploy the Blueprint or create a Web Service with **Build Command** `npm install && npm run build`, **Start Command** `npm start`, and **Plan** `Free`. Set `NODE_ENV=production`. Render supplies `PORT` automatically.

Free Render services sleep after inactivity and their local filesystem is temporary. This app currently stores its SQLite database locally, so accounts and scan history may reset after restarts or redeploys. Use persistent external storage/a database before relying on it for real data.

## Environment variables

Copy `.env.example` to `.env` for local use. Set `SESSION_SECRET` to a long random value and configure `ADMIN_EMAIL` / `ADMIN_PASSCODE` only if needed. Add any API keys in Render's Environment settings, never in source code. The included Firebase client configuration is public client-side configuration; restrict its API key in Google Cloud/Firebase settings and configure authorized domains before enabling Google sign-in.

## Important limitations

This is a student/demo cybersecurity project, not a replacement for a production antivirus or security service. Do not upload confidential files or real personal data. Sample datasets and model outputs are for demonstration.
