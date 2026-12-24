#!/usr/bin/env python3
"""Analyze a GCP Idle Finder inventory without inventing savings."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIDENCE_POINTS = {"high": 70, "medium": 45, "review": 20}

# Readiness gate: findings on resources younger than this have too little
# operating history to support savings claims.
DEFAULT_MIN_HISTORY_DAYS = 14
# A resource must have been idle at least this long to earn "high" confidence.
HIGH_CONFIDENCE_IDLE_DAYS = 15
SECONDS_PER_MONTH = 30 * 24 * 3600

# Reserved addresses that Google services or peering depend on. Releasing one
# can break private service access (for example Cloud SQL private IP).
MANAGED_ADDRESS_PURPOSES = {
    "VPC_PEERING",
    "PRIVATE_SERVICE_CONNECT",
    "IPSEC_INTERCONNECT",
    "NAT_AUTO",
    "DNS_RESOLVER",
    "SERVERLESS",
}

# Keys reported under "Inventory checked", in display order.
INVENTORY_KEYS = (
    "instances",
    "disks",
    "addresses",
    "snapshots",
    "images",
    "sql_instances",
    "clusters",
    "run_services",
    "forwarding_rules",
    "backend_services",
    "storage_buckets",
    "recommendations",
)
# Collected for completeness but not analyzed by any rule (no evidence of
# idleness can be derived from a listing alone).
# Cloud SQL and GKE rules are scaffolds: written from API docs but never run
# against a project with those APIs enabled. They stay off unless the user
# opts in with --include-experimental.
EXPERIMENTAL_KEYS = {"sql_instances", "clusters"}

INVENTORY_ONLY_KEYS = {"storage_buckets"}

_FRACTION = re.compile(r"\.(\d+)")


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    # Python 3.10 fromisoformat rejects more than 6 fractional digits, and
    # Google Recommender emits 9. Truncate; sub-microsecond precision is moot.
    text = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def age_days(item: dict[str, Any], as_of: datetime) -> int | None:
    created = parse_time(
        item.get("creationTimestamp")
        or item.get("createTime")
        or item.get("creation_time")
        or item.get("timeCreated")
    )
    if created is None:
        return None
    return max(0, (as_of - created).days)


def short_location(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.rstrip("/").split("/")[-1]


def number(value: Any) -> float | None:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def money(value: float | None) -> str:
    return "Not estimated" if value is None else f"${value:,.2f}"


def finding(
    *,
    rule: str,
    resource_type: str,
    name: str,
    location: str,
    confidence: str,
    evidence: str,
    action: str,
    age: int | None = None,
    size_gb: float | None = None,
    estimated_monthly_savings: float | None = None,
    source: str = "GCP Idle Finder rule",
) -> dict[str, Any]:
    score = CONFIDENCE_POINTS[confidence]
    if age is not None:
        score += min(15, age // 30)
    if size_gb:
        score += min(15, int(size_gb // 100) + (5 if size_gb >= 100 else 0))
    if estimated_monthly_savings:
        score += min(15, int(estimated_monthly_savings // 25))
    return {
        "rule": rule,
        "resource_type": resource_type,
        "name": name or "(unnamed)",
        "location": location,
        "confidence": confidence,
        "priority_score": min(100, score),
        "age_days": age,
        "size_gb": size_gb,
        "estimated_monthly_savings_usd": (
            round(estimated_monthly_savings, 2)
            if estimated_monthly_savings is not None
            else None
        ),
        "evidence": evidence,
        "recommended_next_step": action,
        "source": source,
        "preliminary": False,
    }


def recommender_cost(item: dict[str, Any]) -> tuple[float | None, str]:
    """Return (monthly USD savings or None, explanatory note).

    Google represents projected savings as a negative cost change. The
    projection is normalized to a 30-day month when it states a duration, and
    is never shown as dollars when the currency is not USD.
    """
    impact = item.get("primaryImpact") or {}
    projection = impact.get("costProjection") or {}
    cost = projection.get("cost") or {}
    units = number(cost.get("units"))
    nanos = number(cost.get("nanos"))
    if units is None and nanos is None:
        return None, ""
    total = (units or 0) + ((nanos or 0) / 1_000_000_000)
    if total >= 0:
        return None, ""
    savings = abs(total)
    currency = str(cost.get("currencyCode") or "USD").upper()
    if currency != "USD":
        return None, (
            f"Recommender projected {currency} {savings:,.2f}; it is not "
            "converted, so no USD estimate is shown."
        )
    note = ""
    duration = number(str(projection.get("duration", "")).rstrip("s"))
    if duration and duration > 0:
        if abs(duration - SECONDS_PER_MONTH) > 1:
            note = (
                f"Recommender projection covered {duration / 86400:g} days; "
                "normalized to a 30-day month."
            )
        savings *= SECONDS_PER_MONTH / duration
    return savings, note


def recommender_savings(item: dict[str, Any]) -> float | None:
    return recommender_cost(item)[0]


RULE_KIND = {
    "unattached_disk": "disk",
    "reserved_unused_ip": "address",
    "stopped_vm_retained_storage": "instance",
    "old_snapshot_review": "snapshot",
    "old_custom_image_review": "image",
    "stopped_cloud_sql": "sql",
}
PATH_KIND = {
    "disks": "disk",
    "instances": "instance",
    "addresses": "address",
    "globaladdresses": "address",
    "images": "image",
    "snapshots": "snapshot",
}


def recommendation_targets(recommendation: dict[str, Any]) -> list[tuple[str | None, str, str]]:
    """Parse (kind, name, location) from Recommender target resource paths."""
    paths: list[str] = []
    for value in recommendation.get("targetResources") or []:
        if isinstance(value, str):
            paths.append(value)
    content = recommendation.get("content") or {}
    for group in content.get("operationGroups") or []:
        for operation in (group or {}).get("operations") or []:
            resource = (operation or {}).get("resource")
            if isinstance(resource, str):
                paths.append(resource)
    targets = []
    for path in paths:
        parts = [part for part in path.split("/") if part]
        if len(parts) < 2:
            continue
        name = parts[-1]
        kind = PATH_KIND.get(parts[-2])
        if "cloudsql" in path and parts[-2] == "instances":
            kind = "sql"
        location = ""
        for marker in ("zones", "regions"):
            if marker in parts and parts.index(marker) + 1 < len(parts):
                location = parts[parts.index(marker) + 1]
        targets.append((kind, name, location))
    return targets


def recommendation_kind(recommendation: dict[str, Any], description: str) -> str | None:
    recommender = str(recommendation.get("_idle_finder_recommender") or "").lower()
    for token, kind in (
        ("cloudsql", "sql"),
        (".disk.", "disk"),
        (".address.", "address"),
        (".image.", "image"),
        (".instance.", "instance"),
    ):
        if token in recommender:
            return kind
    text = description.lower()
    if "cloud sql" in text:
        return "sql"
    for pattern, kind in (
        (r"\bdisk\b", "disk"),
        (r"\b(ip|address)\b", "address"),
        (r"\bimage\b", "image"),
        (r"\b(vm|instance)\b", "instance"),
    ):
        if re.search(pattern, text):
            return kind
    return None


def locations_compatible(left: str, right: str) -> bool:
    if not left or not right:
        return True
    return left == right or left.startswith(right) or right.startswith(left)


def find_matching_finding(
    recommendation: dict[str, Any],
    description: str,
    tracked: list[tuple[str | None, dict[str, Any]]],
) -> dict[str, Any] | None:
    """Match a recommendation to a rule finding by resource type and name.

    Never matches on name alone when the type is known to differ, and never
    guesses when a bare name matches more than one resource.
    """
    for kind, name, location in recommendation_targets(recommendation):
        for tracked_kind, item in tracked:
            if (
                tracked_kind is not None
                and (kind is None or kind == tracked_kind)
                and item["name"] == name
                and locations_compatible(item["location"], location)
            ):
                return item
    names = set(re.findall(r"'([^']+)'", description))
    if not names:
        return None
    kind = recommendation_kind(recommendation, description)
    rec_location = str(recommendation.get("_idle_finder_location") or "")
    matches = [
        item
        for tracked_kind, item in tracked
        if tracked_kind is not None
        and item["name"] in names
        and (kind is None or kind == tracked_kind)
        and (kind == "sql" or locations_compatible(item["location"], rec_location))
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def is_gke_volume(disk: dict[str, Any]) -> bool:
    labels = disk.get("labels") or {}
    if any(str(key).startswith("goog-gke-volume") for key in labels):
        return True
    return "kubernetes.io/created-for" in str(disk.get("description") or "")


def analyze(
    inventory: dict[str, Any],
    pricing: dict[str, float],
    as_of: datetime,
    snapshot_age_days: int,
    image_age_days: int,
    min_history_days: int = DEFAULT_MIN_HISTORY_DAYS,
    include_experimental: bool = False,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for disk in inventory.get("disks", []) or []:
        users = disk.get("users") or []
        if users:
            continue
        age = age_days(disk, as_of)
        size = number(disk.get("sizeGb"))
        rate = pricing.get("disk_gb_month", 0)
        estimate = size * rate if size is not None and rate > 0 else None
        # Idle time is measured from the last detach when Google reports it;
        # creation age only proves idleness for a disk that was never attached.
        detached = parse_time(disk.get("lastDetachTimestamp"))
        idle = max(0, (as_of - detached).days) if detached else age
        idle_basis = "since last detach" if detached else "since creation"
        confidence = (
            "high"
            if idle is not None and idle >= HIGH_CONFIDENCE_IDLE_DAYS
            else "medium"
        )
        gke_note = ""
        if is_gke_volume(disk):
            confidence = "medium"
            gke_note = (
                " Looks like a GKE persistent volume; confirm in the cluster "
                "that no PersistentVolume or retained claim still needs it."
            )
        findings.append(
            finding(
                rule="unattached_disk",
                resource_type="Persistent disk",
                name=str(disk.get("name", "")),
                location=short_location(disk.get("zone")),
                confidence=confidence,
                evidence=(
                    f"No attached users are listed; size={size:g} GB; "
                    f"age={age if age is not None else 'unknown'} days; "
                    f"idle {idle if idle is not None else 'unknown'} days "
                    f"({idle_basis}).{gke_note}"
                    if size is not None
                    else "No attached users are listed; size is unknown."
                    f" Idle {idle if idle is not None else 'unknown'} days "
                    f"({idle_basis}).{gke_note}"
                ),
                action=(
                    "Confirm owner and recovery need. If retained data matters, "
                    "snapshot/archive first; then approve deletion through your "
                    "normal change process."
                ),
                age=age,
                size_gb=size,
                estimated_monthly_savings=estimate,
            )
        )

    for address in inventory.get("addresses", []) or []:
        users = address.get("users") or []
        status = str(address.get("status", "")).upper()
        address_type = str(address.get("addressType", "EXTERNAL")).upper()
        if users or status != "RESERVED":
            continue
        if str(address.get("purpose") or "").upper() in MANAGED_ADDRESS_PURPOSES:
            # Reserved for VPC peering / private service access and similar
            # Google-managed use; an empty users list does not mean unused.
            continue
        age = age_days(address, as_of)
        rate = pricing.get("idle_external_ip_month", 0)
        estimate = rate if rate > 0 and address_type == "EXTERNAL" else None
        confidence = (
            "high"
            if address_type == "EXTERNAL" and age is not None and age >= 15
            else "medium"
        )
        findings.append(
            finding(
                rule="reserved_unused_ip",
                resource_type="Reserved IP address",
                name=str(address.get("name", "")),
                location=short_location(address.get("region")) or "global",
                confidence=confidence,
                evidence=(
                    f"Status=RESERVED, type={address_type}, no users listed; "
                    f"age={age if age is not None else 'unknown'} days."
                ),
                action=(
                    "Confirm no DNS, allowlist, partner integration, or planned "
                    "launch depends on this address before releasing it."
                ),
                age=age,
                estimated_monthly_savings=estimate,
            )
        )

    for instance in inventory.get("instances", []) or []:
        status = str(instance.get("status", "")).upper()
        if status not in {"TERMINATED", "STOPPED", "SUSPENDED"}:
            continue
        disks = instance.get("disks") or []
        age = age_days(instance, as_of)
        findings.append(
            finding(
                rule="stopped_vm_retained_storage",
                resource_type="Compute Engine VM",
                name=str(instance.get("name", "")),
                location=short_location(instance.get("zone")),
                confidence="medium",
                evidence=(
                    f"Status={status}; {len(disks)} attached disk(s) remain; "
                    f"machine type={short_location(instance.get('machineType')) or 'unknown'}."
                ),
                action=(
                    "Confirm whether this is a recovery, seasonal, or abandoned "
                    "workload. Price retained disks, suspended memory state, and "
                    "IPs separately; do not assume the stopped VM itself is "
                    "still incurring compute charges."
                ),
                age=age,
            )
        )

    for snapshot in inventory.get("snapshots", []) or []:
        age = age_days(snapshot, as_of)
        if age is None or age < snapshot_age_days:
            continue
        size = number(snapshot.get("storageBytes"))
        # Snapshots are incremental: the source disk size is only an upper
        # bound on stored size, so it is never used as the size or for pricing.
        size_gb = size / (1024**3) if size is not None else None
        source_gb = number(snapshot.get("diskSizeGb"))
        rate = pricing.get("snapshot_gb_month", 0)
        estimate = size_gb * rate if size_gb is not None and rate > 0 else None
        findings.append(
            finding(
                rule="old_snapshot_review",
                resource_type="Snapshot",
                name=str(snapshot.get("name", "")),
                location=short_location(snapshot.get("storageLocations", [""])[0])
                if isinstance(snapshot.get("storageLocations"), list)
                and snapshot.get("storageLocations")
                else "",
                confidence="medium",
                evidence=(
                    f"Age={age} days; status={snapshot.get('status', 'unknown')}; "
                    f"stored size={size_gb:.2f} GB."
                    if size_gb is not None
                    else f"Age={age} days; stored size was not reported"
                    + (
                        f" (source disk is {source_gb:g} GB; snapshots are "
                        "incremental, so that is only an upper bound)."
                        if source_gb is not None
                        else "."
                    )
                ),
                action=(
                    "Match against the retention policy and recovery objective. "
                    "Keep, archive, or delete only after owner approval."
                ),
                age=age,
                size_gb=size_gb,
                estimated_monthly_savings=estimate,
            )
        )

    for image in inventory.get("images", []) or []:
        age = age_days(image, as_of)
        if age is None or age < image_age_days:
            continue
        size_bytes = number(image.get("archiveSizeBytes"))
        size_gb = size_bytes / (1024**3) if size_bytes is not None else None
        rate = pricing.get("image_gb_month", 0)
        estimate = size_gb * rate if size_gb is not None and rate > 0 else None
        findings.append(
            finding(
                rule="old_custom_image_review",
                resource_type="Custom image",
                name=str(image.get("name", "")),
                location="global",
                confidence="medium",
                evidence=f"Age={age} days; status={image.get('status', 'unknown')}.",
                action=(
                    "Confirm no template, rollback, or disaster-recovery process "
                    "still references this image."
                ),
                age=age,
                size_gb=size_gb,
                estimated_monthly_savings=estimate,
            )
        )

    sql_items = (inventory.get("sql_instances", []) or []) if include_experimental else []
    for sql in sql_items:
        settings = sql.get("settings") or {}
        activation = str(settings.get("activationPolicy", "")).upper()
        state = str(sql.get("state", "")).upper()
        if activation != "NEVER" and state not in {"STOPPED", "SUSPENDED"}:
            continue
        findings.append(
            finding(
                rule="stopped_cloud_sql",
                resource_type="Cloud SQL instance",
                name=str(sql.get("name", "")),
                location=str(sql.get("region") or short_location(sql.get("gceZone"))),
                confidence="medium",
                evidence=(
                    f"Experimental rule, not validated on a live project. State={state or 'unknown'}; activationPolicy="
                    f"{activation or 'unknown'}; tier={settings.get('tier', 'unknown')}."
                ),
                action=(
                    "Confirm retention and recovery requirements. Compare retained "
                    "storage/backup cost with an export-and-delete option."
                ),
                age=age_days(sql, as_of),
            )
        )

    cluster_items = (inventory.get("clusters", []) or []) if include_experimental else []
    for cluster in cluster_items:
        findings.append(
            finding(
                rule="gke_inventory_review",
                resource_type="GKE cluster",
                name=str(cluster.get("name", "")),
                location=str(cluster.get("location") or short_location(cluster.get("zone"))),
                confidence="review",
                evidence=(
                    f"Experimental rule, not validated on a live project. "
                    f"Status={cluster.get('status', 'unknown')}; "
                    f"currentNodeCount={cluster.get('currentNodeCount', 'unknown')}. "
                    "No utilization evidence was collected."
                ),
                action=(
                    "Review workload utilization, node-pool sizing, Autopilot fit, "
                    "and Google idle-cluster recommendations before calling this waste."
                ),
                age=age_days(cluster, as_of),
            )
        )

    for service in inventory.get("run_services", []) or []:
        if not isinstance(service, dict):
            continue
        metadata = service.get("metadata") or {}
        template = ((service.get("spec") or {}).get("template") or {})
        template_metadata = template.get("metadata") or {}
        annotations = {
            **(metadata.get("annotations") or {}),
            **(template_metadata.get("annotations") or {}),
        }
        min_values = [
            number(annotations.get("run.googleapis.com/minScale")),
            number(annotations.get("autoscaling.knative.dev/minScale")),
        ]
        min_instances = max([value for value in min_values if value is not None], default=0)
        if min_instances <= 0:
            continue
        labels = metadata.get("labels") or {}
        findings.append(
            finding(
                rule="cloud_run_min_instances",
                resource_type="Cloud Run service",
                name=str(metadata.get("name") or service.get("name") or ""),
                location=str(labels.get("cloud.googleapis.com/location") or ""),
                confidence="medium",
                evidence=(
                    f"Minimum instances configured: {min_instances:g}. "
                    "Warm instances can incur idle billing even without requests."
                ),
                action=(
                    "Confirm the latency or background-work requirement. If cold "
                    "starts are acceptable, test reducing minimum instances to 0 "
                    "through your normal deployment process."
                ),
                age=age_days(metadata, as_of),
            )
        )

    empty_backend_services: set[str] = set()
    for service in inventory.get("backend_services", []) or []:
        if not isinstance(service, dict) or service.get("backends"):
            continue
        name = str(service.get("name", ""))
        empty_backend_services.add(name)
        findings.append(
            finding(
                rule="backend_service_no_backends",
                resource_type="Backend service",
                name=name,
                location=short_location(service.get("region")) or "global",
                confidence="medium",
                evidence=(
                    "Backend service has no backends attached; "
                    f"scheme={service.get('loadBalancingScheme', 'unknown')}, "
                    f"protocol={service.get('protocol', 'unknown')}."
                ),
                action=(
                    "Confirm no deployment is about to attach backends. If the "
                    "load balancer is retired, remove its forwarding rule, URL "
                    "map, and backend service through your change process."
                ),
                age=age_days(service, as_of),
            )
        )
    for rule in inventory.get("forwarding_rules", []) or []:
        if not isinstance(rule, dict):
            continue
        target_service = short_location(rule.get("backendService"))
        if not target_service or target_service not in empty_backend_services:
            continue
        findings.append(
            finding(
                rule="forwarding_rule_no_backends",
                resource_type="Forwarding rule",
                name=str(rule.get("name", "")),
                location=short_location(rule.get("region")) or "global",
                confidence="medium",
                evidence=(
                    f"Routes to backend service '{target_service}', which has no "
                    f"backends; scheme={rule.get('loadBalancingScheme', 'unknown')}, "
                    f"IP={rule.get('IPAddress', 'unknown')}."
                ),
                action=(
                    "Confirm the load balancer is retired. Forwarding rules and "
                    "their reserved IPs are typically billed while they exist; "
                    "price them from your billing data before claiming savings."
                ),
                age=age_days(rule, as_of),
            )
        )

    tracked = [(RULE_KIND.get(item["rule"]), item) for item in findings]
    for recommendation in inventory.get("recommendations", []) or []:
        if not isinstance(recommendation, dict):
            continue
        state = ((recommendation.get("stateInfo") or {}).get("state") or "").upper()
        if state and state != "ACTIVE":
            continue
        description = str(
            recommendation.get("description") or "Google Recommender finding"
        )
        recommender = str(
            recommendation.get("_idle_finder_recommender") or "Google Recommender"
        )
        existing = find_matching_finding(recommendation, description, tracked)
        savings, cost_note = recommender_cost(recommendation)
        if existing is not None:
            existing["confidence"] = "high"
            existing["priority_score"] = max(existing["priority_score"], 70)
            # Only replace an existing (pricing-file) estimate when Google
            # actually supplied a figure.
            if savings is not None:
                existing["estimated_monthly_savings_usd"] = round(savings, 2)
            existing["evidence"] += (
                f" Google Recommender also flags this resource: {description}"
            )
            if cost_note:
                existing["evidence"] += f" {cost_note}"
            existing["source"] = "GCP Idle Finder rule + Google Cloud Recommender"
            continue
        findings.append(
            finding(
                rule="google_recommender",
                resource_type="Recommender finding",
                name=description,
                location=str(recommendation.get("_idle_finder_location") or ""),
                confidence="high",
                evidence=(
                    f"Active recommendation from {recommender}."
                    + (f" {cost_note}" if cost_note else "")
                ),
                action=(
                    "Open the recommendation in Google Cloud, confirm owner and "
                    "recovery impact, then approve or dismiss it through your "
                    "normal change process."
                ),
                estimated_monthly_savings=savings,
                source="Google Cloud Recommender",
            )
        )

    for item in findings:
        age = item["age_days"]
        if age is not None and age < min_history_days:
            # Readiness gate: too little history to rank as confirmed waste.
            item["preliminary"] = True
            if item["confidence"] == "high":
                item["confidence"] = "medium"
                item["priority_score"] = min(item["priority_score"], 69)

    return sorted(
        findings,
        key=lambda item: (
            -item["priority_score"],
            -(item["estimated_monthly_savings_usd"] or 0),
            item["name"].lower(),
        ),
    )


INVENTORY_LABELS = {
    "instances": "Compute Engine VMs",
    "disks": "Persistent disks",
    "addresses": "Reserved IP addresses",
    "snapshots": "Snapshots",
    "images": "Custom images",
    "sql_instances": "Cloud SQL instances",
    "clusters": "GKE clusters",
    "run_services": "Cloud Run services",
    "forwarding_rules": "Forwarding rules",
    "backend_services": "Backend services",
    "storage_buckets": "Storage buckets",
    "recommendations": "Recommender findings",
}


EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def clean_error(message: Any) -> str:
    """Single-line, email-free error text, even for inventories collected by older builds."""
    text = EMAIL.sub("[redacted-email]", str(message or "unknown error"))
    if "SERVICE_DISABLED" in text or "has not been used in project" in text:
        match = re.search(r"([A-Za-z ]+ API) has not been used", text)
        service = match.group(1).strip() if match else "API"
        return f"{service} is disabled or has not been used in this project; check not completed."
    lines = text.strip().splitlines()
    return " ".join(lines[0].split())[:500] if lines else "unknown error"


def inventory_line(
    key: str,
    inventory: dict[str, Any],
    failed: set[str],
    include_experimental: bool = False,
) -> str:
    """Describe one collection without ever presenting a failed check as zero."""
    label = INVENTORY_LABELS.get(key, key.replace("_", " ").title())
    if key not in ("disks", "addresses"):
        return f"- {label}: not included in the free edition"
    if key in EXPERIMENTAL_KEYS and not include_experimental:
        return f"- {label}: not covered in this release (experimental, off)"
    if key not in inventory:
        return f"- {label}: not collected"
    count = len(inventory.get(key) or [])
    if key in failed:
        if count == 0:
            return f"- {label}: not checked (see Checks not completed)"
        return f"- {label}: {count} found; some checks did not complete"
    suffix = " (inventory only; no rule applied)" if key in INVENTORY_ONLY_KEYS else ""
    return f"- {label}: {count}{suffix}"


def render_report(
    inventory: dict[str, Any],
    findings: list[dict[str, Any]],
    as_of: datetime,
    min_history_days: int = DEFAULT_MIN_HISTORY_DAYS,
    include_experimental: bool = False,
) -> str:
    counts = Counter(item["confidence"] for item in findings)
    firm = [item for item in findings if not item.get("preliminary")]
    preliminary = [item for item in findings if item.get("preliminary")]
    known_savings = sum(item["estimated_monthly_savings_usd"] or 0 for item in firm)
    has_estimate = any(
        item["estimated_monthly_savings_usd"] is not None for item in firm
    )
    prelim_savings = sum(
        item["estimated_monthly_savings_usd"] or 0 for item in preliminary
    )
    prelim_has_estimate = any(
        item["estimated_monthly_savings_usd"] is not None for item in preliminary
    )
    errors = [e for e in (inventory.get("errors") or []) if str(e.get("check", "")).split(":")[0] in ("disks", "addresses")]
    if not include_experimental:
        errors = [
            e for e in errors
            if str(e.get("check", "")).split(":")[0] not in EXPERIMENTAL_KEYS
        ]
    failed = {str(error.get("check", "")).split(":")[0] for error in errors}

    lines = [
        "# GCP Idle Finder Report",
        "",
        f"- Project: `{inventory.get('project', 'unknown')}`",
        f"- Collected: {inventory.get('collected_at', 'unknown')}",
        f"- Analyzed: {as_of.isoformat()}",
        "- Mode: read-only; no resources were modified",
        "",
    ]
    if preliminary:
        lines.extend(
            [
                f"> **Preliminary — insufficient history for savings claims.** "
                f"{len(preliminary)} finding(s) involve resources under "
                f"{min_history_days} days old. They are listed for review, are "
                "not ranked as confirmed waste, and are excluded from the "
                "savings total.",
                "",
            ]
        )
    lines += [
        "## Executive summary",
        "",
        f"- Findings: **{len(findings)}** "
        f"({counts.get('high', 0)} high, {counts.get('medium', 0)} medium, "
        f"{counts.get('review', 0)} review-only)",
        f"- Evidence-backed estimated monthly savings: **{money(known_savings if has_estimate else None)}**",
    ]
    if preliminary and prelim_has_estimate:
        lines.append(
            f"- Preliminary estimates (excluded from the total above): "
            f"{money(prelim_savings)}"
        )
    lines += [
        "- Findings without a dollar estimate are not assumed to be free; "
        "their cost was not proven by the supplied evidence.",
        "",
        "## Inventory checked",
        "",
    ]
    for key in INVENTORY_KEYS:
        lines.append(inventory_line(key, inventory, failed, include_experimental))

    lines.extend(["", "## Checks not completed", ""])
    if errors:
        for error in errors:
            lines.append(
                f"- `{error.get('check', 'unknown')}`: {clean_error(error.get('error'))}"
            )
    else:
        lines.append("- None reported by the collector.")

    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append(
            "No candidates matched the current rules. This does not prove the project "
            "has no waste; rightsizing, egress, BigQuery, commitments, and "
            "utilization-based findings require additional evidence."
        )
        lines.append("")
    for index, item in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {index}. {item['name']}",
                "",
                f"- Type: {item['resource_type']}",
                f"- Location: {item['location'] or 'unknown'}",
                f"- Confidence: **{item['confidence']}** "
                f"(priority {item['priority_score']}/100)"
                + (
                    f" — Preliminary: under {min_history_days} days of history"
                    if item.get("preliminary")
                    else ""
                ),
                f"- Age: {item['age_days'] if item['age_days'] is not None else 'unknown'} days",
                f"- Size: {item['size_gb']:.2f} GB"
                if item["size_gb"] is not None
                else "- Size: unknown",
                f"- Estimated monthly savings: {money(item['estimated_monthly_savings_usd'])}",
                f"- Evidence: {item['evidence']}",
                f"- Source: {item['source']}",
                f"- Next step: {item['recommended_next_step']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Decision checklist",
            "",
            "- [ ] Owner confirmed for every high-confidence finding",
            "- [ ] Disaster-recovery and compliance retention checked",
            "- [ ] DNS, allowlists, templates, and rollback dependencies checked",
            "- [ ] Snapshot/archive replacement cost included where applicable",
            "- [ ] Savings validated against billing export or invoice",
            "- [ ] Cleanup approved through the normal change process",
            "- [ ] Post-cleanup billing checked after one full billing cycle",
            "",
            "## Boundary",
            "",
            "This is an idle/orphaned-resource triage, not a full GCP cost, "
            "performance, security, or architecture audit. Do not delete a "
            "resource solely because it appears in this report.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze a GCP Idle Finder inventory JSON file."
    )
    parser.add_argument("inventory", help="Inventory JSON from collect_inventory.py")
    parser.add_argument("--out-dir", default="report", help="Output directory")
    parser.add_argument(
        "--pricing",
        help="Not available in the free edition",
    )
    parser.add_argument(
        "--as-of",
        help="ISO timestamp for reproducible analysis; defaults to now (UTC)",
    )
    parser.add_argument(
        "--min-history-days",
        type=int,
        default=DEFAULT_MIN_HISTORY_DAYS,
        help="Resources younger than this are labelled Preliminary (default: 14)",
    )
    parser.add_argument(
        "--include-experimental",
        action="store_true",
        help="Also run the Cloud SQL and GKE scaffold rules (not validated on a live project)",
    )
    parser.add_argument("--snapshot-age-days", type=int, default=90)
    parser.add_argument("--image-age-days", type=int, default=180)
    args = parser.parse_args()

    inventory_path = Path(args.inventory)
    args.pricing = None  # free edition: no pricing file
    try:
        inventory = json.loads(inventory_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read inventory: {exc}", file=sys.stderr)
        return 2
    if not isinstance(inventory, dict):
        print("Inventory must be a JSON object.", file=sys.stderr)
        return 2

    pricing: dict[str, float] = {}
    FREE_KEYS = {"disks", "addresses"}
    ALL_LISTS = {"instances", "snapshots", "images", "sql_instances", "clusters", "run_services", "backend_services", "forwarding_rules", "storage_buckets", "recommendations"}
    if args.pricing:
        try:
            raw_pricing = json.loads(Path(args.pricing).read_text())
            pricing = {
                str(key): float(value)
                for key, value in raw_pricing.items()
                if isinstance(value, (int, float))
            }
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Could not read pricing file: {exc}", file=sys.stderr)
            return 2

    inventory = {k: v for k, v in inventory.items() if k in FREE_KEYS or k not in ALL_LISTS}
    as_of = parse_time(args.as_of) if args.as_of else datetime.now(timezone.utc)
    if as_of is None:
        print("--as-of must be an ISO timestamp.", file=sys.stderr)
        return 2

    findings = analyze(
        inventory,
        pricing,
        as_of,
        snapshot_age_days=args.snapshot_age_days,
        image_age_days=args.image_age_days,
        min_history_days=args.min_history_days,
        include_experimental=args.include_experimental,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.md").write_text(
        render_report(
            inventory, findings, as_of, args.min_history_days, args.include_experimental
        )
    )
    print(f"Wrote {out_dir / 'report.md'}")
    print(f"Findings: {len(findings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
