#!/usr/bin/env python3
"""Collect a read-only Google Cloud inventory for GCP Idle Finder.

FREE EDITION: disks and addresses only. Only allowlisted `list` commands are executed; anything else is refused in code. Authentication is inherited
from the user's existing gcloud configuration; no credentials are read or
stored by this script.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TIMEOUT_SECONDS = 30

# The only gcloud command groups this collector may run. Every entry ends in
# "list"; run_json refuses anything else before a process is started.
ALLOWED_COMMANDS = frozenset(
    {
        ("compute", "disks", "list"),
        ("compute", "addresses", "list"),
    }
)
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def summarize_error(message: str) -> str:
    """Return a concise, share-safe error summary."""
    text = EMAIL_PATTERN.sub("[redacted-email]", message)
    if "SERVICE_DISABLED" in text or "has not been used in project" in text:
        service = "API"
        match = re.search(r"([A-Za-z ]+ API) has not been used", text)
        if match:
            service = match.group(1).strip()
        return f"{service} is disabled or has not been used in this project; check not completed."
    first = " ".join(text.strip().splitlines()[0].split()) if text.strip() else "command failed"
    return first[:500]


def run_json(command: list[str]) -> tuple[Any, str | None]:
    """Run one allowlisted command and parse JSON output."""
    if (
        not command
        or command[0] != "gcloud"
        or tuple(command[1:4]) not in ALLOWED_COMMANDS
    ):
        return [], "Blocked: command is not on the read-only list allowlist."
    if command and command[0] == "gcloud" and "--quiet" not in command:
        command = [*command, "--quiet"]
    env = dict(os.environ)
    env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], f"{type(exc).__name__}: {exc}"

    if result.returncode != 0:
        message = (result.stderr or result.stdout or "command failed").strip()
        return [], summarize_error(message)

    if not result.stdout.strip():
        return [], None
    try:
        return json.loads(result.stdout), None
    except json.JSONDecodeError as exc:
        return [], f"Could not parse JSON output: {exc}"


def collect(
    inventory: dict[str, Any], key: str, command: list[str]
) -> list[Any]:
    print(f"Checking {key}...", flush=True)
    started = time.monotonic()
    data, error = run_json(command)
    elapsed = time.monotonic() - started
    print(
        f"  {'not checked' if error else 'done'} in {elapsed:.1f}s",
        flush=True,
    )
    if error:
        inventory["errors"].append(
            {"check": key, "command": " ".join(command), "error": error}
        )
        inventory[key] = []
        return []
    if isinstance(data, dict):
        # Some list commands return an object envelope. Preserve it as one
        # item rather than silently discarding evidence.
        data = [data]
    if not isinstance(data, list):
        inventory["errors"].append(
            {
                "check": key,
                "command": " ".join(command),
                "error": f"Unexpected JSON type: {type(data).__name__}",
            }
        )
        inventory[key] = []
        return []
    inventory[key] = data
    return data


def location_name(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value.rstrip("/").split("/")[-1]


def collect_recommendations(
    inventory: dict[str, Any], project: str
) -> None:
    """Collect selected idle-resource recommendations where available.

    Recommender locations differ by resource type. Failures are recorded as
    "not checked" evidence and never treated as an empty result.
    """
    zones: set[str] = set()
    regions: set[str] = set()

    for item in inventory.get("instances", []):
        zone = location_name(item.get("zone"))
        if zone:
            zones.add(zone)
            regions.add(zone.rsplit("-", 1)[0])
    for item in inventory.get("disks", []):
        zone = location_name(item.get("zone"))
        if zone:
            zones.add(zone)
            regions.add(zone.rsplit("-", 1)[0])
    for item in inventory.get("addresses", []):
        region = location_name(item.get("region"))
        if region:
            regions.add(region)
    for item in inventory.get("sql_instances", []):
        region = item.get("region") or location_name(item.get("gceZone"))
        if isinstance(region, str) and region:
            regions.add(region.rsplit("-", 1)[0] if region[-2:-1] == "-" else region)

    requests: list[tuple[str, str]] = []
    for zone in sorted(zones):
        requests.append((zone, "google.compute.instance.IdleResourceRecommender"))
        requests.append((zone, "google.compute.disk.IdleResourceRecommender"))
    for region in sorted(regions):
        requests.append((region, "google.compute.address.IdleResourceRecommender"))
        if inventory.get("sql_instances"):
            requests.append((region, "google.cloudsql.instance.IdleRecommender"))
    requests.append(("global", "google.compute.image.IdleResourceRecommender"))

    recommendations: list[Any] = []
    for location, recommender in requests:
        command = [
            "gcloud",
            "recommender",
            "recommendations",
            "list",
            f"--project={project}",
            f"--location={location}",
            f"--recommender={recommender}",
            "--format=json",
        ]
        print(f"Checking recommendations {recommender} in {location}...", flush=True)
        data, error = run_json(command)
        if error:
            inventory["errors"].append(
                {
                    "check": f"recommendations:{recommender}:{location}",
                    "command": " ".join(command),
                    "error": error,
                }
            )
            continue
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    item = dict(item)
                    item["_idle_finder_recommender"] = recommender
                    item["_idle_finder_location"] = location
                recommendations.append(item)
    inventory["recommendations"] = recommendations


def redact(value: Any, project: str) -> Any:
    """Redact the project ID, project numbers, and email addresses.

    The project ID is replaced only as a whole token, so a project named
    "test" does not corrupt words such as "latest".
    """
    if isinstance(value, str):
        text = EMAIL_PATTERN.sub("[redacted-email]", value)
        text = re.sub(r"(?<=projects/)\d+", "REDACTED_PROJECT_NUMBER", text)
        pattern = r"(?<![A-Za-z0-9-])" + re.escape(project) + r"(?![A-Za-z0-9-])"
        return re.sub(pattern, "REDACTED_PROJECT", text)
    if isinstance(value, list):
        return [redact(item, project) for item in value]
    if isinstance(value, dict):
        return {key: redact(item, project) for key, item in value.items()}
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect disks and reserved addresses (read-only, free edition).")
    parser.add_argument("--project", required=True, help="Exact Google Cloud project ID")
    parser.add_argument("--out", default="inventory.json", help="Output JSON path")
    parser.add_argument("--timeout", type=int, default=30, help="Per-command timeout in seconds")
    args = parser.parse_args()
    global TIMEOUT_SECONDS
    TIMEOUT_SECONDS = max(5, args.timeout)
    if shutil.which("gcloud") is None:
        print("gcloud was not found. Install the Google Cloud CLI, authenticate yourself, and rerun.", file=sys.stderr)
        return 2
    project = args.project.strip()
    if not project:
        print("Project ID cannot be empty.", file=sys.stderr)
        return 2
    inventory: dict[str, Any] = {"schema_version": "1.0", "product": "GCP Idle Finder (free edition)", "project": project,
                                 "collected_at": datetime.now(timezone.utc).isoformat(), "read_only": True, "errors": []}
    base = [f"--project={project}", "--format=json"]
    for key, command in [("disks", ["gcloud", "compute", "disks", "list", *base]),
                         ("addresses", ["gcloud", "compute", "addresses", "list", *base])]:
        collect(inventory, key, command)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
