---
name: gcp-idle-finder-lite
description: Free edition. Read-only check of one Google Cloud project for unattached persistent disks and unused reserved IP addresses, with a Markdown report. Never deletes or changes anything and never invents prices. The full edition adds stopped VMs, snapshots, images, Cloud Run, load balancers, Google Recommender merge, savings estimates, CSV and JSON, and redaction. Use for find idle or orphaned GCP resources. Command - /gcp-idle-finder-lite
---

# GCP Idle Finder (free edition)

Read-only review of **unattached disks** and **unused reserved IPs** in one project. A report of candidates, not an automated cleanup.

## Safety contract
- Read-only only. Never run create, update, delete, stop, start, resize, detach, release or IAM-changing commands. The collector refuses anything but `gcloud compute disks list` and `gcloud compute addresses list`.
- Never ask the user to paste credentials, keys or tokens. Use their existing `gcloud` login; if missing, tell them to run `gcloud auth login` themselves.
- Confirm the exact project ID first. One project at a time.
- Every finding is a candidate: age alone does not prove a resource is unused. State the evidence.
- No invented prices. This edition shows no dollar estimates; write "cost not estimated".
- Keep the inventory and report local; they contain resource names and project IDs.

## Script Location & Execution
Locate this skill's installation directory (e.g. `~/.claude/skills/gcp-idle-finder-lite/`, `~/.agents/skills/gcp-idle-finder-lite/`, or the directory containing this `SKILL.md`).
Set `SKILL_DIR` to that directory path when executing scripts.

## Workflow
1. Read `<SKILL_DIR>/references/permissions.md`; confirm read-only access.
2. Run the collector:
   ```bash
   python3 <SKILL_DIR>/scripts/collect_inventory.py --project PROJECT_ID --out inventory.json
   ```
3. A failed check means "not checked", never "no waste found". Say which checks failed.
4. Run the analyzer:
   ```bash
   python3 <SKILL_DIR>/scripts/analyze_inventory.py inventory.json --out-dir report
   ```
5. Read `<SKILL_DIR>/references/rules.md`. Review each finding against labels, owners and exclusions; resources under 14 days old are labelled Preliminary.
6. Deliver `report/report.md`: scope, what was and was not checked, the candidates with evidence, and for each a decision: keep, snapshot/archive first, or delete after approval. Do not execute cleanup.

## Not in this edition
Stopped or suspended VMs, snapshots and images, Cloud Run, load balancers, Google Recommender, savings estimates, pricing files, CSV and JSON outputs and project redaction. The report lists them as "not collected", never as zero.

<!-- upgrade:start -->
## About this edition
This is the free edition of **gcp-idle-finder** by Oculix. It covers unattached disks and unused reserved IPs.
To unlock stopped/suspended VMs, stale snapshots & images, warm Cloud Run services, load balancers with no backends, Google Recommender merge, evidence-based dollar savings estimates, and CSV/JSON reports, see the full edition at https://oculix.io/skills/gcp-idle-finder/
<!-- upgrade:end -->
