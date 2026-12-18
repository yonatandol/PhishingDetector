# Gmail Add-on Setup (Assignment 1 Bonus)

This Google Workspace Gmail Add-on scans any email directly from your Gmail inbox by sending its metadata, body, and attachment names to your deployed AWS backend (`POST /api/scan`).

## Quick Test Install (Developer Mode — Free, No Publishing Needed)

1. Deploy your AWS infrastructure (Phase 2–4) and copy the **ALB DNS URL** from Terraform output (e.g., `http://phishing-detector-alb-xxxx.us-east-1.amazonaws.com`).
2. Go to [script.google.com](https://script.google.com) and click **New project**.
3. Open **Project Settings** (gear icon) and check **Show "appsscript.json" manifest file in editor**.
4. Replace the contents of `appsscript.json` with [appsscript.json](./appsscript.json).
5. Replace the contents of `Code.gs` with [Code.gs](./Code.gs), and set `BACKEND_BASE_URL` to your ALB URL.
6. Click **Deploy → Test deployments → Install**.
7. Open [Gmail](https://mail.google.com), click any email, and click the **Email Phishing Detector** icon in the right-hand sidebar to view the live risk score and indicators.
