# Oracle Always Free host

This profile runs the full scan, Gemini triage, Docker patch verification and approval workflow on one Ubuntu 24.04 Arm VM. The Render Free deployment is a scanner-only demo.

Use an Always Free `VM.Standard.A1.Flex` instance in the tenancy's home region with **2 OCPUs, 12 GB RAM and a 50 GB boot volume**. These values fit the published Always Free allowance when no other A1 resources consume it. Capacity is not guaranteed.

Oracle also lists `VM.Standard.E2.1.Micro` as Always Free, but its 1 GB RAM and fractional CPU are too small for a dependable Docker sandbox and full scanner/AI workflow. In India West (Mumbai, `ap-mumbai-1`), there is only one availability domain. If A1 reports **out of capacity** there, wait and retry; selecting another fault domain does not add capacity. Do not switch to a non-Always-Free shape or another region just to bypass the error. The console's estimated boot-volume price does not reflect the Always Free allowance; confirm the Always Free badge and stay within the tenancy's free storage quota.

Sources: [Oracle Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm), [Mumbai region domains](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm), [Oracle Free Tier capacity FAQ](https://www.oracle.com/cloud/free/faq/).

## Install

Connect as `ubuntu` with the private SSH key paired with the public key attached at instance creation. The commands below run on the VM. Use the current `main` commit, and never commit `/etc/agentic-appsec/app.env`.

```bash
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y git python3-venv python3-pip docker.io caddy
sudo systemctl enable --now docker
sudo useradd --system --home /var/lib/agentic-appsec --shell /usr/sbin/nologin appsec
sudo usermod -aG docker appsec
sudo install -d -o appsec -g appsec -m 0700 /var/lib/agentic-appsec
sudo install -d -o root -g root -m 0755 /opt/agentic-appsec
sudo git clone https://github.com/Harsh-9110/Agentic-AppSec.git /opt/agentic-appsec
sudo python3 -m venv /opt/agentic-appsec/.venv
sudo /opt/agentic-appsec/.venv/bin/python -m pip install --upgrade pip
sudo /opt/agentic-appsec/.venv/bin/python -m pip install '/opt/agentic-appsec[scanners,ai,workflow]'
cd /opt/agentic-appsec
sudo docker build -f docker/sandbox.Dockerfile -t agentic-appsec-sandbox:0.3.0 .
sudo docker pull aquasec/trivy:0.66.0
sudo docker create --name appsec-trivy-extract aquasec/trivy:0.66.0
sudo docker cp appsec-trivy-extract:/usr/local/bin/trivy /usr/local/bin/trivy
sudo docker rm appsec-trivy-extract
sudo chmod 0755 /usr/local/bin/trivy
sudo -u appsec /opt/agentic-appsec/.venv/bin/python -m app.rag.cli index --path /var/lib/agentic-appsec/chroma
sudo install -d -o root -g root -m 0700 /etc/agentic-appsec
sudo install -o root -g root -m 0600 deploy/oracle/agentic-appsec.service /etc/systemd/system/agentic-appsec.service
```

Create `/etc/agentic-appsec/app.env` from [`.env.example`](../../.env.example), replacing every placeholder. Generate separate random secrets for `APPSEC_WEBHOOK_SECRET`, `APPSEC_API_TOKEN` and `APPSEC_APPROVAL_TOKENS`; set the last one to a JSON object mapping `Harsh-9110` to its own token. A fine-grained GitHub token needs Contents: read and Pull requests: read for the allowed repository. A Google AI Studio API key enables the selected Gemini free quota model. Set the file mode to `0600`, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now agentic-appsec
curl --fail http://127.0.0.1:8000/healthz
sudo journalctl -u agentic-appsec -n 100 --no-pager
```

## HTTPS

For a public IPv4 address `203.0.113.10`, `appsec.203-0-113-10.sslip.io` resolves to that address without creating an account. Replace `SITE_HOST` in [Caddyfile.example](Caddyfile.example) with that hostname and install it as `/etc/caddy/Caddyfile`. Open inbound TCP 80 and 443 in the OCI subnet security list and the VM firewall, then run `sudo systemctl reload caddy`. Caddy obtains and renews the public TLS certificate. Keep port 8000 bound to loopback.

Verify `https://HOST/healthz`, `https://HOST/`, a real PR scan, Gemini triage, a Docker-verified patch and a human approval. Register a GitHub pull-request webhook to `https://HOST/webhooks/github` with the configured webhook secret and `application/json` content type. The GitHub Actions fallback may require an Actions policy change for its `pull_request_target` trigger.

The `appsec` user has Docker daemon access so it can launch constrained verification containers. Treat this as root-level access to the dedicated VM. Keep the host patched, do not run unrelated workloads there, and restrict SSH ingress to your IP when possible. Model free quotas can throttle requests; the app retains unresolved findings when that happens.
