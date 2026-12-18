# Live Demo Runbook & Interview Cheat-Sheet

Keep this page open during your follow-up interview—it has every command, where to click in AWS CloudWatch, and plain-English answers to likely questions.

---

## 1. Pre-Interview Setup (15 Minutes Before the Call)
RDS takes ~6–8 minutes to provision, and the assignment explicitly allows creating it in advance:
```powershell
# Confirm AWS identity (make sure you're in your Free Plan account)
aws sts get-caller-identity

# Create Layer 1 (VPC + Security Groups + RDS PostgreSQL + Secrets Manager)
terraform -chdir=infra/01-foundation init
terraform -chdir=infra/01-foundation apply -auto-approve
```
Leave **Layer 2 (`02-application`)** undeployed so you can run it live during the interview!

---

## 2. Live Interview Demo Script (~5 Minutes)

### Step A — Deploy the Application & Monitoring Live (~2–3 min)
```powershell
terraform -chdir=infra/02-application init
terraform -chdir=infra/02-application apply -auto-approve
```
Copy the printed outputs:
- `app_url` → your public ALB website URL
- `cloudwatch_dashboard_url` → direct link to your CloudWatch Dashboard

### Step B — Verify the Live App & Load Balancing
1. Wait ~90 seconds for the 2 EC2 instances to finish bootstrapping and pass `/health`.
2. Open `app_url` in your browser:
   - Check the green top-right **Healthy** pill (`DB: postgresql · Cache: connected · Node: i-0...`).
   - Click **Paste Text → Phishing (.eml) → Scan Email** (first scan = `Cache: MISS`).
   - Click **Scan Email** a second time on the exact same email → **`Cache: HIT`** + lower latency!
   - Refresh or scan again to show `Served By` alternating between your **2 EC2 Instance IDs**.
3. Run the load-test script to populate graphs across both EC2s:
   ```powershell
   python scripts/load_test.py --url <app_url> --requests 40 --concurrency 5
   ```
   Point out the summary: **both EC2 Instance IDs served requests** and **cache hits jumped to 39/40**!

---

## 3. Answering the 5 Monitoring Questions (Section 1.1)

Open `cloudwatch_dashboard_url` in the AWS Console—all 5 answers are on one screen:

| Interviewer Question | Where to Point |
|---|---|
| **1. Are the EC2 instances healthy?** | Widget **1 (EC2 & Target Group Health)**: `HealthyHostCount = 2`, `UnHealthyHostCount = 0`, `StatusCheckFailed = 0` + Alarm `phishing-detector-unhealthy-ec2-targets` (`OK`). |
| **2. How much CPU / system resources are they using?** | Widget **2 (EC2 System Resources)**: AWS `CPUUtilization` + **CloudWatch Agent** custom `mem_used_percent` and `disk_used_percent`. |
| **3. How many requests are reaching the Load Balancer?** | Widget **3 (ALB Request Volume & Latency)**: `RequestCount` spike from our load test + Average & P95 `TargetResponseTime`. |
| **4. Are requests succeeding or failing?** | Widget **4 (Request Outcomes)**: `HTTPCode_Target_2XX_Count` (green) vs `4XX` / `5XX` / `ELB_5XX` + Alarm `phishing-detector-alb-target-5xx-errors`. |
| **5. Where can application logs be viewed?** | Widget **6 (Live Application Logs)** right on the dashboard, OR **CloudWatch → Logs → Log groups → `/phishing-detector/app`** (and saved Logs Insights query `phishing-detector-recent-scans-and-requests`). |

---

## 4. Optional Live Failover / Troubleshooting Demo
If the interviewer asks *"What happens if one EC2 instance fails?"*:
1. Go to **EC2 → Instances** → select one of the 2 `phishing-detector-ec2` instances → click **Connect → Session Manager** *(no SSH key needed!)*.
2. Stop the app service to simulate a crash:
   ```bash
   sudo systemctl stop phishing-detector
   ```
3. Watch what happens:
   - Within ~30 seconds, **Target Group → Targets** marks that EC2 **Unhealthy** (because `/health` fails).
   - Refresh the website (`app_url`): **zero downtime**—100% of requests route to the surviving EC2 in the other AZ.
   - CloudWatch Alarm `unhealthy-ec2-targets` transitions to **In alarm**.
   - Either restart it (`sudo systemctl start phishing-detector`) or let the Auto Scaling Group replace the unhealthy node automatically!

### Quick Troubleshooting Commands (via SSM Session Manager)
```bash
# Check app service status
sudo systemctl status phishing-detector

# Tail live structured JSON app logs
sudo tail -n 50 /var/log/phishing-detector/app.log

# Check EC2 boot/bootstrap log
sudo cat /var/log/user-data.log

# Check CloudWatch Agent status
sudo /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a status

# Test local app health directly on the EC2
curl -i http://127.0.0.1:8000/health
```

---

## 5. Plain-English Answers to Common Interview Questions

- **Why did you split Terraform into `01-foundation` and `02-application`?**
  > RDS takes 6–8 minutes to spin up, while the app/ALB/monitoring layer takes ~2–3 minutes. Splitting them lets us keep the database layer stable (and pre-provision it for demos) while iterating on or redeploying the application layer quickly.
- **Why is SSH (port 22) closed on the EC2 instances?**
  > Opening port 22 to the internet increases attack surface and requires managing SSH keys. Instead, we attach `AmazonSSMManagedInstanceCore` to the EC2 IAM role and connect via **AWS SSM Session Manager**, which is IAM-authenticated and audited without exposing any inbound port.
- **Why are EC2s in public subnets instead of private subnets with a NAT Gateway?**
  > A NAT Gateway costs ~\$32/month plus data fees. To stay well within the \$100 Free Plan budget without sacrificing inbound security, EC2s are in public subnets for outbound AWS API/package access only, while their Security Group blocks *all* inbound traffic except port `8000` from the ALB Security Group. RDS and ElastiCache stay strictly in private subnets.
- **How does the app know the database password without hardcoding it?**
  > Terraform generates a random 24-character password and stores it in **AWS Secrets Manager**. Each EC2 instance fetches it at boot using its scoped IAM role (`secretsmanager:GetSecretValue` on that single secret ARN) and writes a `chmod 640` env file for `systemd`.
- **What happens if ElastiCache (Redis) goes down?**
  > Our `CacheService` uses 0.5-second timeouts and catches Redis errors, automatically falling back to direct scanning so users never see an error—just a `Cache: MISS` until Redis recovers.

---

## 6. Clean Teardown Checklist (Run Right After Testing / Interview!)
Always destroy **Layer 2 first**, then **Layer 1**:
```powershell
terraform -chdir=infra/02-application destroy -auto-approve
terraform -chdir=infra/01-foundation destroy -auto-approve
```
Then verify in the **AWS Console** (`eu-north-1`) that **0 billable resources** remain:
- **EC2**: 0 running instances, 0 Load Balancers, 0 EBS volumes
- **RDS**: 0 databases, 0 snapshots
- **ElastiCache**: 0 Redis clusters
- **S3**: artifact bucket deleted
- **Billing / Credits**: verify remaining Free Plan credits
