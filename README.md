# GCP Idle Finder (Lite Edition)

> Read-only Google Cloud cost-waste triage for AI coding agents (Claude Code, Gemini CLI, Cursor, Antigravity).

[![Skills CLI](https://img.shields.io/badge/skills-installable-blue)](https://skills.sh)
[![License](https://img.shields.io/badge/license-Oculix%20Free-green)](LICENSE.md)

**GCP Idle Finder Lite** inspects a Google Cloud project for unattached persistent disks and unused static IP addresses, outputting an evidence-backed Markdown triage report.

---

## Quickstart

Install directly into your AI coding agent via the Agent Skills CLI:

```bash
# Install globally for all agents (Claude Code, Gemini CLI, Cursor, Codex)
npx skills add oculixllc/gcp-idle-finder-lite -g -a '*'

# Or install globally for Claude Code specifically:
npx skills add oculixllc/gcp-idle-finder-lite -g -a claude-code

# Or install to current project only:
npx skills add oculixllc/gcp-idle-finder-lite
```

### Manual Installation

- **Claude Code:** Copy this repository into `~/.claude/skills/gcp-idle-finder-lite/`
- **Gemini CLI / Antigravity:** Copy this repository into `~/.gemini/skills/gcp-idle-finder-lite/` (or `.agents/skills/gcp-idle-finder-lite/`)

---

## How It Works

Once installed, simply ask your agent:

```text
/gcp-idle-finder-lite
```
or:
```text
Scan project my-prod-project for idle disks and unattached static IPs.
```

### Safety & Permissions Contract

- **100% Read-Only:** The underlying collector script strictly executes only allowlisted `gcloud compute disks list` and `gcloud compute addresses list` commands. Any modification or deletion command is hard-refused in code.
- **Inherited Authentication:** Uses your existing `gcloud` CLI login (`gcloud auth login`). It never requests, stores, or transmits credentials.
- **Local & Private:** Project IDs, resource names, and reports remain entirely on your local machine.
- **Zero Dollar Inventions:** Does not invent fictional savings figures. Resources are categorized with factual operating history and evidence.

---

## Lite vs. Hybrid Pro

| Feature | Lite Edition (Free) | Hybrid Pro ($149) | Done-For-You Audit ($495) |
| :--- | :---: | :---: | :---: |
| **Unattached Disks** | ✅ | ✅ | ✅ |
| **Unused Reserved IPs** | ✅ | ✅ | ✅ |
| **Stopped / Suspended VMs** | ❌ | ✅ | ✅ |
| **Stale Snapshots & Images** | ❌ | ✅ | ✅ |
| **Warm Cloud Run Services** | ❌ | ✅ | ✅ |
| **Orphaned Load Balancers** | ❌ | ✅ | ✅ |
| **Google Recommender Merge** | ❌ | ✅ | ✅ |
| **Evidence-Based Dollar Savings** | ❌ | ✅ | ✅ |
| **Structured CSV / JSON Exports** | ❌ | ✅ | ✅ |
| **1-Year Cloud API & Rule Updates** | ❌ | ✅ | ✅ |
| **Architect-Delivered Executive Audit** | ❌ | ❌ | ✅ |

Need the complete 6-point waste engine or an architect-certified cleanup audit?
👉 **Upgrade to Hybrid Pro or book an audit at [oculix.io/skills/gcp-idle-finder](https://oculix.io/skills/gcp-idle-finder/)**

---

## License

Copyright (c) 2026 Oculix LLC. Free for personal or internal business use on authorized Google Cloud projects. See [LICENSE.md](LICENSE.md).
