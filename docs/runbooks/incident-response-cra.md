# Runbook: incident response and Cyber Resilience Act reporting

> **Legal note.** This runbook summarises the reporting obligations of the Cyber Resilience Act
> (Regulation (EU) 2024/2847, Article 14; reporting applies from 11 September 2026) as an
> operational checklist. It is not legal advice. Before relying on it, check the dates, deadlines,
> thresholds and whether and how the CRA applies to this project (commercial activity,
> open-source steward status, remote data processing) against the final legal text, the
> implementing and delegated acts, ENISA's single reporting platform guidance and the guidance of
> the national CSIRT designated as coordinator. Personal data breaches follow GDPR Art. 33/34 in
> parallel (72 h to the supervisory authority).

## Triggers

Start this runbook (and the CRA clock, see below) for:

- **Actively exploited vulnerability** in the product: the GitHub App, `api`, `worker`, the sandbox
  runner/images, the published container images. Examples: exploitation seen in logs, a sandbox or
  gVisor escape, prompt injection that exfiltrates data or posts attacker-controlled content.
- **Severe incident** with an impact on the product's security: an incident that affects or can
  affect the availability, authenticity, integrity or confidentiality of sensitive or important data
  or functions, or that led or can lead to malicious code being introduced or executed in the
  product or in users' systems. Examples: stolen GitHub App private key, compromised CI/CD or GHCR
  images, attacker code on the app VM, leaked customer source code.

Lower-severity issues follow the normal security issue process (private vulnerability reporting,
fix, advisory) without the CRA clock; voluntary reporting (Art. 15) remains possible.

## Roles

| Role | Responsibility |
| --- | --- |
| Incident commander (IC) | Declares the incident and severity, records T0, owns decisions and deadlines |
| Security lead | Containment, investigation, evidence collection and chain of custody |
| Communications lead | Users, GitHub Security Advisory, status updates |
| Legal / compliance | CRA and GDPR applicability, notifications to the CSIRT/ENISA and the data protection authority |
| Scribe | Incident log with UTC timestamps, evidence register |

One person may hold several roles; the IC is always named in the incident log.

## Deadlines (from T0 = when the manufacturer became aware)

| Report | Actively exploited vulnerability | Severe incident |
| --- | --- | --- |
| Early warning | within **24 h** | within **24 h** |
| Notification | vulnerability notification within **72 h** | incident notification within **72 h** |
| Final report | within **14 days after a corrective or mitigating measure is available** | within **one month after the incident notification** |
| Channel | ENISA single reporting platform, to the CSIRT designated as coordinator (and ENISA) | same |
| Users | inform impacted users without undue delay (risk, mitigations, corrective measures) | same |

Content to prepare: early warning - affected product, whether exploitation/malicious act is
suspected, Member States where the product is available (EU-wide for a public GitHub App).
Notification - nature of the vulnerability or incident and of the exploit, corrective and
mitigating measures taken, measures users can take, sensitivity of the information. Final report -
description and severity/impact, root cause, information on the malicious actor if available,
details of the security update or other corrective measures, cross-border impact. The CSIRT may
request intermediate reports.

## 1. Detect and triage (first hour)

1. Sources: GlitchTip alerts, Beszel alerts, Langfuse anomalies (cost, tool calls, outputs), GitHub
   private vulnerability reports, user reports, Squid denials, Fail2Ban, Hetzner abuse mails.
2. Open a private incident log; name the IC; record **T0** in UTC and why.
3. Classify: SEV1 (trigger above, CRA clock running), SEV2 (security impact, no trigger yet),
   SEV3. Re-assess every few hours; reclassification moves T0 only if awareness changes.

## 2. Contain

- Stop reviews: [kill-switch.md](kill-switch.md) (level 3 at least; level 6 for anything involving
  the sandbox).
- Snapshot affected VMs before changing them:
  `hcloud server create-image --type snapshot --description "incident-<id>" <server>`.
- Rotate exposed credentials ([secret-rotation.md](secret-rotation.md)); rebuild a suspect runner
  from Terraform instead of cleaning it.

## 3. Collect evidence (before cleanup)

App VM (`ssh ops@<app_ip>`); replace `<start>` with the beginning of the suspicious window (UTC):

```bash
IR=/var/tmp/ir-<id>; sudo install -d -m 0700 "$IR"
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
PG=$(svc postgres)
q() { sudo docker exec -i "$PG" psql -U prreview -d prreview -v ON_ERROR_STOP=1 -c "$1"; }

# Audit log: append-only and hash-chained; prove integrity, then export the window.
sudo docker exec "$API" prreview audit-verify | sudo tee "$IR/audit-verify.json"
q "\copy (SELECT * FROM audit_log WHERE ts >= '<start>' ORDER BY id) TO STDOUT WITH CSV HEADER" | sudo tee "$IR/audit_log.csv" >/dev/null
q "\copy (SELECT * FROM review_runs WHERE created_at >= '<start>' ORDER BY created_at) TO STDOUT WITH CSV HEADER" | sudo tee "$IR/review_runs.csv" >/dev/null
q "\copy (SELECT * FROM webhook_deliveries WHERE received_at >= '<start>') TO STDOUT WITH CSV HEADER" | sudo tee "$IR/webhook_deliveries.csv" >/dev/null
q "\copy (SELECT f.* FROM findings f JOIN review_runs r ON r.id = f.run_id WHERE r.created_at >= '<start>') TO STDOUT WITH CSV HEADER" | sudo tee "$IR/findings.csv" >/dev/null

# Logs of every app container, sshd and Docker.
for name in api worker migrate postgres; do
  sudo docker logs --timestamps --since '<start>' "$(svc "$name")" 2>&1 | sudo tee "$IR/$name.log" >/dev/null
done
sudo journalctl --since '<start>' -u ssh -u docker -u fail2ban | sudo tee "$IR/journal.log" >/dev/null
sudo sh -c "cd $IR && sha256sum -- * > SHA256SUMS"
```

Runner VM (`ssh ops@<runner_ip>`): logs of `sandbox-runner` (job ids, durations) and
`egress-proxy` (every allowed/denied CONNECT), leftover sandbox containers, journal:

```bash
IR=/var/tmp/ir-<id>; sudo install -d -m 0700 "$IR"; cd /opt/prreview-runner
sudo docker compose logs --timestamps --since '<start>' sandbox-runner | sudo tee "$IR/sandbox-runner.log" >/dev/null
sudo docker compose logs --timestamps --since '<start>' egress-proxy | sudo tee "$IR/egress-proxy.log" >/dev/null
sudo docker ps -a --filter label=prreview.sandbox | sudo tee "$IR/sandbox-containers.txt" >/dev/null
sudo journalctl --since '<start>' | sudo tee "$IR/journal.log" >/dev/null
sudo sh -c "cd $IR && sha256sum -- * > SHA256SUMS"
```

Langfuse: the `trace_id`/`trace_url` columns of `review_runs` identify the traces of affected
reviews (prompts, tool calls, model outputs, cost). Export them from the Langfuse UI or API:

```bash
curl -fsS -u "$LANGFUSE_PUBLIC_KEY:$LANGFUSE_SECRET_KEY" \
  "https://cloud.langfuse.com/api/public/traces/<trace_id>" -o "trace-<trace_id>.json"
```

Also export GlitchTip events of the window, GitHub App "Recent Deliveries" and the organization
audit log. Copy everything (`scp -r`) to encrypted, access-restricted storage; record who
collected what, when, and the SHA-256 sums (chain of custody). Keep customer source code out of
reports unless strictly needed.

## 4. Notify

1. **CRA**: submit the early warning, notification and final report through ENISA's single
   reporting platform within the deadlines above; record submission IDs and timestamps.
2. **GDPR**: if personal data is affected, the controller notifies the supervisory authority within
   72 h unless the breach is unlikely to result in a risk (Art. 33) and informs data subjects when
   the risk is high (Art. 34). Clarify controller/processor roles with installation owners.
3. **Users**: publish a GitHub Security Advisory (request a CVE) once a fix or mitigation exists;
   tell impacted installation owners directly what happened, the affected period and data, what
   was done and what they should do (e.g. rotate secrets that appeared in reviewed pull requests,
   distrust bot comments from the window). Use release notes and a README banner for everyone else.

## 5. Eradicate and recover

Fix and release through CI, rotate secrets, rebuild the runner from Terraform, restore the
database if integrity is in doubt ([backup-restore.md](backup-restore.md)), run
`prreview audit-verify`, then lift the kill switches step by step while watching GlitchTip and
Langfuse.

## 6. After the incident

Within five working days: blameless review, timeline, root cause, action items with owners. Add
the attack pattern to `redteam/corpus` and the evaluation datasets, update the threat model and
these runbooks. File the incident record with the CRA technical documentation (kept at least
10 years or for the support period, whichever is longer - Art. 13(13)).
