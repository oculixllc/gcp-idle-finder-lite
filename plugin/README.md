# GCP Idle Finder Lite

> Read-only Google Cloud cost-waste triage plugin for Claude Code.

**GCP Idle Finder Lite** inspects a Google Cloud project for unattached persistent disks and unused static IP addresses, outputting an evidence-backed triage report.

## How It Works

Once installed, invoke the skill:

```text
/gcp-idle-finder-lite
```

or:

```text
Scan project my-prod-project for idle disks and unattached static IPs.
```

### Safety & Permissions Contract

- **100% Read-Only:** Strictly executes allowlisted `gcloud compute disks list` and `gcloud compute addresses list` queries.
- **Inherited Authentication:** Uses your existing `gcloud` CLI login (`gcloud auth login`). It never requests, stores, or transmits credentials.
- **Local & Private:** Project IDs, resource names, and reports remain entirely on your local machine. Zero data exfiltration.
- **Zero Dollar Inventions:** Does not invent fictional savings figures. Resources are categorized with factual operating history and evidence.

---

## License

Copyright (c) 2026 Oculix LLC. Free for personal or internal business use on authorized Google Cloud projects.
