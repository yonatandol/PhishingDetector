# Email Phishing Detector — Cloud Monitoring Engineer Assignment

A cloud-ready **Email Phishing Detector** (CLI + FastAPI Web Application + Gmail Add-on) combining **deterministic technical rules** with optional **Gemini AI (`gemini-2.5-flash`)** contextual analysis, deployed on **AWS (`eu-north-1`)** using **Terraform** with high availability, least-privilege security, **Amazon RDS (PostgreSQL)** persistence, **AWS ElastiCache (Redis)** caching, and **CloudWatch** end-to-end observability.

---

## Architecture Overview

```text
                    Internet (Web UI / API / Gmail Add-on)
                                      │
                                      ▼
                     ┌─────────────────────────────────┐
                     │  Application Load Balancer      │  (Public Subnets, Multi-AZ)
                     │  HTTP :80  •  /health checks    │
                     └───────────┬───────────┬─────────┘
                                 │ :8000     │ :8000
                     ┌───────────▼──┐     ┌──▼───────────┐
                     │ EC2 Instance │     │ EC2 Instance │  (Auto Scaling Group: min=2, desired=2)
                     │   (AZ-a)     │     │   (AZ-b)     │  FastAPI + CloudWatch Agent + SSM
                     └──┬────────┬──┘     └──┬────────┬──┘
                        │        │           │        │
                        │        └─────┬─────┘        │
                        │              ▼ :6379        │
                        │     ┌─────────────────┐     │
                        │     │ AWS ElastiCache │     │  (Private Subnets — Bonus Cache)
                        │     │    (Redis 7)    │     │
                        │     └─────────────────┘     │
                        │                             │
                        └──────────────┬──────────────┘
                                       ▼ :5432
                             ┌───────────────────┐
                             │    Amazon RDS     │       (Private Subnets, Encrypted)
                             │  (PostgreSQL 16)  │       Credentials in Secrets Manager
                             └───────────────────┘

  Observability: CloudWatch Dashboard • CloudWatch Logs (/phishing-detector/app) • Alarms + SNS
```

---

## Repository Structure

```text
├── app/
│   ├── detector/                 # Pure-Python phishing analysis engine (shared by CLI & Web)
│   │   ├── models.py             # ParsedEmail, Indicator, ScanResult dataclasses
│   │   ├── parser.py             # .eml (RFC 822/MIME), .txt, and structured JSON parser
│   │   ├── rules.py              # Links, spoofed senders, wording, attachments checks
│   │   ├── ai_analyzer.py        # Optional Gemini AI contextual analyzer with graceful fallback
│   │   └── engine.py             # Hybrid risk scoring (0–100) & Verdict-First summary engine
│   ├── backend/                  # FastAPI backend (REST API, RDS/SQLite, Redis cache, JSON logs)
│   ├── frontend/                 # Verdict-First dark Web UI (SAFE/SUSPICIOUS/PHISHING + history)
│   ├── samples/                  # Sample phishing (.eml, .txt) and legitimate (.txt) emails
│   ├── tests/                    # Unit & API integration tests (pytest)
│   └── cli.py                    # Assignment 1 CLI script with local action history
├── gmail-addon/                  # Assignment 1 Bonus: Google Workspace Gmail Add-on
├── infra/
│   ├── 01-foundation/            # Layer 1: Multi-AZ VPC, Security Groups, RDS, Secrets Manager
│   └── 02-application/           # Layer 2: S3 bundle, IAM, ALB, 2x EC2 ASG, ElastiCache, CloudWatch
├── scripts/
│   └── load_test.py              # Concurrent traffic generator for ALB/Cache/CloudWatch demos
├── docs/
│   ├── architecture.md           # Availability, Security, Permissions, Reliability & Cost design
│   ├── demo-runbook.md           # Live interview deployment, monitoring & troubleshooting guide
│   └── screenshots/              # Verification screenshots (UI, AWS Console, CloudWatch, Destroy)
├── Dockerfile
├── docker-compose.yml            # Local full stack (App + PostgreSQL + Redis)
└── requirements.txt
```

---

## Assignment 1 — Local Usage (CLI & Web App)

### 1. Setup Virtual Environment
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Run the CLI Script
```powershell
# Scan sample phishing and legitimate emails
python app/cli.py app/samples/phishing_paypal.eml
python app/cli.py app/samples/phishing_plain.txt
python app/cli.py app/samples/legitimate_team.txt

# View recorded CLI scan history or JSON output
python app/cli.py --history
python app/cli.py app/samples/phishing_plain.txt --json
```

### 3. Run the Web UI Locally
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.backend.main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000** in your browser. Locally it automatically uses SQLite (`phishing_detector.db`) and gracefully skips Redis if `REDIS_URL` is unset.

*(Optional — Full Local Stack with PostgreSQL + Redis via Docker Compose)*:
```powershell
docker compose up --build
```

### 4. Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Assignment 2 — AWS Deployment with Terraform

Terraform is split into **two layers** so **RDS** can be provisioned in advance (since RDS takes ~6–8 minutes) while the **Application + Monitoring** layer deploys live in ~2–3 minutes during the demo.

### Prerequisites
- New AWS Free Plan account (\$100 credit, no credit card) configured via `aws configure` (`eu-north-1`).
- Terraform `>= 1.5` and AWS CLI v2.
- *(Optional)* Free Gemini API key from [aistudio.google.com/apikey](https://aistudio.google.com/apikey) passed via `$env:TF_VAR_gemini_api_key` (never committed to Git).
- **Never commit AWS credentials, `.env`, or `*.tfstate` files** (enforced by `.gitignore`).

### Deploy
```powershell
# Layer 1: VPC, Security Groups, RDS PostgreSQL, Secrets Manager (~6–8 min)
terraform -chdir=infra/01-foundation init
terraform -chdir=infra/01-foundation apply

# Layer 2: ALB, 2x Multi-AZ EC2, IAM, ElastiCache Redis, CloudWatch Dashboard/Logs/Alarms (~2–3 min)
terraform -chdir=infra/02-application init
terraform -chdir=infra/02-application apply
```

Terraform outputs the live **`app_url`**, **`health_url`**, and direct **`cloudwatch_dashboard_url`**.

### Generate Demo Traffic & Verify Load Balancing + Caching
```powershell
python scripts/load_test.py --url <ALB_APP_URL> --requests 40 --concurrency 5
```

### Clean Teardown (Required to Preserve Credits)
Destroy in reverse order (**Layer 2 first, then Layer 1**):
```powershell
terraform -chdir=infra/02-application destroy
terraform -chdir=infra/01-foundation destroy
```

---

## Observability & Monitoring (Section 1.1)

Provisioned automatically via [infra/02-application/monitoring.tf](infra/02-application/monitoring.tf):
1. **EC2 Health**: ALB `HealthyHostCount` / `UnHealthyHostCount` + EC2 `StatusCheckFailed` + Unhealthy Host Alarm.
2. **CPU & System Resources**: EC2 `CPUUtilization` + **CloudWatch Agent** shipping `mem_used_percent` and `disk_used_percent` (`PhishingDetector/EC2`).
3. **ALB Request Volume**: `RequestCount` & `TargetResponseTime` (avg & p95).
4. **Success vs. Failure Rates**: `HTTPCode_Target_2XX_Count`, `4XX`, `5XX`, and `HTTPCode_ELB_5XX_Count` + 5XX Alarm.
5. **Application Logs**: Structured JSON logs streamed to **`/phishing-detector/app`** with a saved **CloudWatch Logs Insights** query and embedded Dashboard table.

---

## Screenshots & Live AWS Verification

### Web Application (Verdict-First UI via AWS ALB)
![Live Web UI](docs/screenshots/SIte.png)

### Gmail Add-on (Hybrid: Rules + Gemini AI & Graceful Fallback)
![Gmail Add-on Hybrid AI](docs/screenshots/Addon1.png)
![Gmail Add-on Phishing Detection](docs/screenshots/Addons2.png)

### AWS Multi-AZ EC2 Instances (`eu-north-1a` & `eu-north-1b`)
![AWS EC2 Console](docs/screenshots/EC2.png)

### CloudWatch Observability Dashboard & Live Application Logs
![EC2 Health and System Resources](docs/screenshots/graphs1.png)
![ALB Request Volume and 2XX/4XX/5XX Outcomes](docs/screenshots/graphs2.png)
![RDS PostgreSQL and ElastiCache Redis](docs/screenshots/graphs3.png)
![CloudWatch Live Application Logs](docs/screenshots/LiveLogs.png)

---

## Further Documentation
- [docs/architecture.md](docs/architecture.md) — Detailed Availability, Security, Permissions, Reliability & Cost decisions.
- [docs/demo-runbook.md](docs/demo-runbook.md) — Step-by-step live demo script, failover test, and troubleshooting guide.
- [gmail-addon/README.md](gmail-addon/README.md) — Installing the optional Gmail Add-on against your live ALB URL.
