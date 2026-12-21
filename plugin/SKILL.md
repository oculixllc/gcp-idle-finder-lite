---
name: gcp-idle-finder-lite
description: Free edition. Read-only check of one Google Cloud project for unattached persistent disks and unused reserved IP addresses, with a Markdown report. Never deletes or changes anything and never invents prices. Command - /gcp-idle-finder-lite
---

# GCP Idle Finder Lite

Read-only review of **unattached persistent disks** and **unused reserved static IPs** in a Google Cloud project. Generates an evidence-backed triage report.

## Safety Contract
- **100% Read-Only:** Never run create, update, delete, stop, detach, release or IAM-changing commands. Only execute read-only listing commands (`gcloud compute disks list`, `gcloud compute addresses list`).
- **Inherited Authentication:** Never ask the user to paste credentials, keys, or secrets. Use their existing `gcloud` login (`gcloud auth login`).
- **Project Confirmation:** Always confirm the exact project ID with the user before inspecting.
- **No Invented Prices:** Never invent dollar savings figures. This edition states "cost not estimated".
- **Local & Private:** All resource names and inventory remain strictly local.

## Workflow

1. Confirm the target GCP project ID with the user.
2. Collect unattached disks:
   ```bash
   gcloud compute disks list --project PROJECT_ID --filter="-users:*" --format="json(name,zone,sizeGb,type,lastDetachTimestamp,creationTimestamp,labels)"
   ```
3. Collect unused reserved static IP addresses:
   ```bash
   gcloud compute addresses list --project PROJECT_ID --filter="status=RESERVED AND -users:*" --format="json(name,region,address,status,creationTimestamp)"
   ```
4. Evaluate findings:
   - **Unattached Disks:** High confidence if idle 15+ days (from `lastDetachTimestamp` or creation); medium confidence otherwise or if labelled as GKE volumes (`goog-gke-volume`).
   - **Unused Reserved IPs:** High confidence if idle 15+ days without attached users; medium otherwise.
   - Any resource under 14 days old is marked as **Preliminary**.
5. Produce a structured Markdown report:
   - **Scope:** Project ID, timestamp, checks performed (Disks, Addresses).
   - **Candidate Findings:** Table of identified unattached disks and reserved IPs with size/region, idle days, confidence level, and recommended review action (Keep, Snapshot/Archive, or Review for Deletion).
   - **Summary:** Total items flagged. Note that destructive actions must be performed manually by the project owner after verification.
