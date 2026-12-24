# Troubleshooting

## `gcloud` not found

Install the Google Cloud CLI and authenticate yourself. The pack does not install software or handle credentials.

## Permission denied for one service

That service was not checked. Ask the project owner for the appropriate viewer role or record the gap in the report. Do not upgrade to Editor/Owner for convenience.

## API not enabled

The collector records the error and continues with other services. Enabling an API is a project change and is outside this read-only skill.

## Cloud Run shows "not checked"

Supply each region explicitly with `--run-region`. This avoids guessing where services live.

## No findings

That means no v1 rule matched. It does not rule out rightsizing, egress, BigQuery, licensing, commitment, or utilization waste.

## Savings show "Not estimated"

This is intentional. Add a pricing file derived from your billing data or validate the candidate in your billing export. Do not copy a generic internet price into a client report without checking region, resource type, discounts, and date.
