---
name: infrastructure-cloud-security-research
description: Infrastructure and cloud security research for explicitly authorized assets. Use when assessing access-control misconfigurations, exposed sensitive configuration, insecure service boundaries, cloud identity weaknesses, vulnerable dependencies, container isolation failures, network exposure, or insecure storage permissions.
paths:
  - "**/*cloud*research*"
  - "**/*infra*research*"
---

# Infrastructure & Cloud Security Research

Read `skills/blackheart` (rules) and `policy/AUTHORIZATION_POLICY.md` (gate) first. **Only
explicitly authorized assets.** Do not access or retain secrets belonging to others.

## Scope

Only the exact hosts, IP ranges, cloud accounts, and repositories in the brief. An IP range is
in scope only if listed. Cloud-provider infrastructure (AWS/GCP/Azure control planes) is almost
never in scope — the *customer's* misconfiguration is. Confirm before scanning.

## 1. Network exposure (authorized hosts only)

```bash
nmap -sV -Pn --top-ports 1000 -T3 --max-rate 200 <authorized-host> -oN nmap.txt
# service/version detection only; NO vulnerability scripts against production without permission
```

Record: exposed services, versions, TLS configuration, authentication on each service, and
anything that looks unintentionally public. Do not brute-force, do not exploit, do not flood.

## 2. Cloud / config review

- Exposed configuration: `.env`, `.git/`, `*.bak`, cloud metadata endpoints reachable from an
  in-scope app (prove with a harmless read of a *non-secret* metadata path if permitted).
- Storage permissions: public buckets owned by the target — prove with a listing of objects
  you are authorized to see; never download third-party data.
- IAM/identity weaknesses: over-broad roles, long-lived keys, missing MFA on privileged
  accounts (describe, do not exploit).
- Container isolation: privileged containers, mounted docker socket, host path mounts.
- Dependency risk: known-vulnerable libraries (`trivy fs`, `trivy image`, `osv-scanner`).

```bash
trivy fs --severity HIGH,CRITICAL .            # dependency + secret scan of a repo
trivy config .                                  # IaC misconfiguration scan
gitleaks detect --source . -v                   # secret scanning
checkov -d .                                    # IaC policy checks (if installed)
```

## 3. Non-destructive proof rules

- Read-only enumeration wherever possible.
- Prove a public resource with the *minimum* object needed and never retain its contents.
- Never touch production control planes, never modify a firewall/role/bucket.
- Stop if a scan would affect availability; lower the rate or stop.

## 4. Evidence to keep

Host/service + version; the exact command; the raw output; the concrete exposure and why it
matters; reproduction steps; the boundary you stayed within. Hand to `blackheart-verifier`
before writing a report.
