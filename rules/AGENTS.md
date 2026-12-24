# Finding rules (free edition)

| Rule | Confidence | Evidence required | What it does not prove |
|---|---|---|---|
| Unattached disk | High when idle 15+ days (from `lastDetachTimestamp`, else creation); medium otherwise and for GKE volumes | No users listed | Data is disposable |
| Reserved unused IP | High for external IP at 15+ days; otherwise medium. VPC peering, private service access and similar managed purposes are skipped | `RESERVED`, no users listed | No DNS or allowlist dependency exists |

## Readiness gate
A finding on a resource younger than 14 days (`--min-history-days`) is labelled Preliminary, capped at medium confidence, and excluded from any savings total.

## No dollar estimates
This edition shows no prices. Age and size are not prices. Say "cost not estimated".
