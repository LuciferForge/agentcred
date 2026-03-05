"""AgentCred Scorer — computes trust scores from static signals."""

from __future__ import annotations

import json
import datetime
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class BucketScore:
    """Score for a single bucket with breakdown."""
    name: str
    weight: float
    score: float  # 0-100
    signals: dict[str, Any] = field(default_factory=dict)
    max_possible: float = 100.0

    @property
    def weighted(self) -> float:
        return self.score * self.weight


@dataclass
class TrustReport:
    """Full trust report for an agent."""
    agent_id: str
    agent_name: str
    report_version: str = "0.1"
    generated_at: str = ""
    composite_score: float = 0.0
    confidence: str = "low"
    grade: str = "U"  # A/B/C/D/F/U(nrated)
    buckets: list[BucketScore] = field(default_factory=list)
    data_points: int = 0
    summary: str = ""
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["buckets"] = [asdict(b) for b in self.buckets]
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    elif score >= 75:
        return "B"
    elif score >= 60:
        return "C"
    elif score >= 40:
        return "D"
    else:
        return "F"


def score_identity(card: dict) -> BucketScore:
    """Bucket A — Identity Completeness (20%)."""
    signals = {}
    points = 0.0
    max_pts = 0.0

    # KYA card exists
    max_pts += 15
    if card:
        points += 15
        signals["kya_card_present"] = True
    else:
        signals["kya_card_present"] = False

    # Ed25519 signature
    max_pts += 20
    sig = card.get("_signature")
    if sig and sig.get("algorithm") == "ed25519":
        points += 20
        signals["signed"] = True
        signals["key_id"] = sig.get("key_id", "unknown")
    else:
        signals["signed"] = False

    # Required fields filled
    required = ["kya_version", "agent_id", "name", "version", "purpose"]
    for f in required:
        max_pts += 5
        val = card.get(f, "")
        filled = bool(val) and not str(val).startswith("TODO")
        signals[f"field_{f}"] = filled
        if filled:
            points += 5

    # Owner info
    max_pts += 10
    owner = card.get("owner", {})
    if owner.get("name") and owner.get("contact"):
        points += 10
        signals["owner_declared"] = True
    else:
        signals["owner_declared"] = False

    # Capabilities declared
    max_pts += 15
    caps = card.get("capabilities", {}).get("declared", [])
    if caps:
        points += 15
        signals["capabilities_count"] = len(caps)
    else:
        signals["capabilities_count"] = 0

    # Denied capabilities (bonus for transparency)
    max_pts += 10
    denied = card.get("capabilities", {}).get("denied", [])
    if denied:
        points += 10
        signals["denied_capabilities"] = len(denied)
    else:
        signals["denied_capabilities"] = 0

    score = (points / max_pts * 100) if max_pts > 0 else 0
    return BucketScore(name="Identity Completeness", weight=0.20, score=score, signals=signals)


def score_security(card: dict, audit_score: int | None = None) -> BucketScore:
    """Bucket B — Security Posture (25%)."""
    signals = {}
    points = 0.0
    max_pts = 0.0

    # Security section exists
    security = card.get("security", {})

    # Last audit
    max_pts += 30
    audit = security.get("last_audit")
    if audit and audit.get("date"):
        points += 20
        signals["last_audit_date"] = audit["date"]
        signals["audit_tool"] = audit.get("tool", "unknown")

        # Recency bonus
        try:
            audit_date = datetime.date.fromisoformat(audit["date"])
            days_ago = (datetime.date.today() - audit_date).days
            if days_ago <= 30:
                points += 10
                signals["audit_recency"] = "fresh"
            elif days_ago <= 90:
                points += 5
                signals["audit_recency"] = "recent"
            else:
                signals["audit_recency"] = "stale"
            signals["audit_days_ago"] = days_ago
        except (ValueError, TypeError):
            signals["audit_recency"] = "invalid_date"
    else:
        signals["last_audit_date"] = None

    # External audit score (from mcp-security-audit)
    max_pts += 25
    if audit_score is not None:
        points += audit_score / 100 * 25
        signals["mcp_security_audit_score"] = audit_score
    elif audit and audit.get("score") is not None:
        s = audit["score"]
        points += s / 100 * 25
        signals["mcp_security_audit_score"] = s
    else:
        signals["mcp_security_audit_score"] = None

    # Injection tested
    max_pts += 20
    if security.get("injection_tested"):
        points += 20
        signals["injection_tested"] = True
    else:
        signals["injection_tested"] = False

    # Known vulnerabilities disclosed (transparency)
    max_pts += 15
    vulns = security.get("known_vulnerabilities", [])
    signals["known_vulns_count"] = len(vulns)
    if isinstance(vulns, list):
        # Having the field at all = transparency
        points += 5
        # All mitigated = bonus
        if vulns and all(v.get("mitigated") for v in vulns):
            points += 10
            signals["all_vulns_mitigated"] = True
        elif not vulns:
            points += 10  # No known vulns is good
            signals["all_vulns_mitigated"] = True
        else:
            signals["all_vulns_mitigated"] = False

    # Compliance frameworks
    max_pts += 10
    frameworks = card.get("compliance", {}).get("frameworks", [])
    if frameworks:
        points += min(10, len(frameworks) * 3)
        signals["compliance_frameworks"] = frameworks
    else:
        signals["compliance_frameworks"] = []

    score = (points / max_pts * 100) if max_pts > 0 else 0
    return BucketScore(name="Security Posture", weight=0.25, score=score, signals=signals)


def score_reliability(card: dict) -> BucketScore:
    """Bucket C — Reliability (35%). Static-only for now — uses card declarations."""
    signals = {}
    points = 0.0
    max_pts = 0.0

    behavior = card.get("behavior", {})

    # Logging enabled
    max_pts += 25
    if behavior.get("logging_enabled"):
        points += 25
        signals["logging_enabled"] = True
    else:
        signals["logging_enabled"] = False

    # Kill switch
    max_pts += 25
    if behavior.get("kill_switch"):
        points += 25
        signals["kill_switch"] = True
    else:
        signals["kill_switch"] = False

    # Rate limiting declared
    max_pts += 20
    rpm = behavior.get("max_actions_per_minute", 0)
    if rpm and rpm > 0:
        points += 20
        signals["rate_limit_declared"] = rpm
    else:
        signals["rate_limit_declared"] = None

    # Escalation policy
    max_pts += 15
    esc = behavior.get("escalation_policy", "")
    if esc and not esc.startswith("TODO"):
        points += 15
        signals["escalation_policy"] = True
    else:
        signals["escalation_policy"] = False

    # Human oversight
    max_pts += 15
    oversight = card.get("compliance", {}).get("human_oversight", "none")
    oversight_scores = {"human-above-the-loop": 15, "human-in-the-loop": 12, "human-on-the-loop": 8, "none": 0}
    points += oversight_scores.get(oversight, 0)
    signals["human_oversight"] = oversight

    score = (points / max_pts * 100) if max_pts > 0 else 0
    signals["note"] = "Static signals only — runtime data not yet available"
    return BucketScore(name="Reliability", weight=0.35, score=score, signals=signals)


def score_reputation(card: dict, github_stars: int | None = None) -> BucketScore:
    """Bucket D — Behavioral Reputation (20%). Static proxy signals."""
    signals = {}
    points = 0.0
    max_pts = 0.0

    # Agent age (from metadata)
    max_pts += 25
    meta = card.get("metadata", {})
    created = meta.get("created_at")
    if created:
        try:
            created_dt = datetime.datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = (datetime.datetime.now(datetime.timezone.utc) - created_dt).days
            if age_days > 365:
                points += 25
            elif age_days > 180:
                points += 20
            elif age_days > 90:
                points += 15
            elif age_days > 30:
                points += 10
            else:
                points += 5
            signals["age_days"] = age_days
        except (ValueError, TypeError):
            signals["age_days"] = None
    else:
        signals["age_days"] = None

    # Dependencies declared (transparency)
    max_pts += 15
    deps = card.get("dependencies", [])
    if isinstance(deps, list) and deps:
        points += 15
        signals["dependencies_declared"] = len(deps)
    else:
        signals["dependencies_declared"] = 0

    # GitHub stars (social proof proxy)
    max_pts += 30
    if github_stars is not None:
        if github_stars >= 1000:
            points += 30
        elif github_stars >= 100:
            points += 20
        elif github_stars >= 10:
            points += 10
        elif github_stars >= 1:
            points += 5
        signals["github_stars"] = github_stars
    else:
        signals["github_stars"] = None

    # Tags/metadata completeness
    max_pts += 15
    tags = meta.get("tags", [])
    if tags:
        points += 10
        signals["tags"] = tags
    else:
        signals["tags"] = []
    updated = meta.get("updated_at")
    if updated:
        points += 5
        signals["updated_at"] = updated

    # Version maturity
    max_pts += 15
    version = card.get("version", "0.0.0")
    try:
        major = int(version.split(".")[0])
        if major >= 1:
            points += 15
        else:
            points += 5
        signals["version"] = version
    except (ValueError, IndexError):
        signals["version"] = version

    score = (points / max_pts * 100) if max_pts > 0 else 0
    signals["note"] = "Static proxy signals — no runtime endorsements yet"
    return BucketScore(name="Behavioral Reputation", weight=0.20, score=score, signals=signals)


def generate_report(
    card: dict,
    audit_score: int | None = None,
    github_stars: int | None = None,
) -> TrustReport:
    """Generate a full trust report from a KYA card and optional signals."""

    bucket_a = score_identity(card)
    bucket_b = score_security(card, audit_score=audit_score)
    bucket_c = score_reliability(card)
    bucket_d = score_reputation(card, github_stars=github_stars)

    buckets = [bucket_a, bucket_b, bucket_c, bucket_d]
    composite = sum(b.weighted for b in buckets)

    # Count data points
    data_points = sum(
        1 for b in buckets for v in b.signals.values()
        if v is not None and v is not False and v != [] and v != 0
    )

    # Confidence based on data coverage
    if data_points >= 15:
        confidence = "medium"
    elif data_points >= 8:
        confidence = "low"
    else:
        confidence = "minimal"

    # Recommendations
    recs = []
    if not bucket_a.signals.get("signed"):
        recs.append("Sign the KYA card with Ed25519: kya keygen && kya sign <card>")
    if not bucket_b.signals.get("injection_tested"):
        recs.append("Run injection testing: pip install ai-injection-guard")
    if bucket_b.signals.get("last_audit_date") is None:
        recs.append("Run a security audit: pip install mcp-security-audit")
    if not bucket_c.signals.get("logging_enabled"):
        recs.append("Enable decision logging for audit trails")
    if not bucket_c.signals.get("kill_switch"):
        recs.append("Implement a kill switch for emergency shutdown")
    if bucket_d.signals.get("age_days") is None:
        recs.append("Add created_at timestamp to metadata")
    if bucket_b.signals.get("audit_recency") == "stale":
        recs.append("Security audit is stale (>90 days) — re-audit recommended")

    # Summary
    grade = _grade(composite)
    summary_parts = []
    if composite >= 75:
        summary_parts.append(f"Agent shows strong trust signals across {data_points} data points.")
    elif composite >= 50:
        summary_parts.append(f"Agent has moderate trust signals with room for improvement.")
    else:
        summary_parts.append(f"Agent has significant trust gaps that should be addressed.")

    if recs:
        summary_parts.append(f"{len(recs)} recommendation(s) to improve score.")

    return TrustReport(
        agent_id=card.get("agent_id", "unknown"),
        agent_name=card.get("name", "unknown"),
        generated_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        composite_score=round(composite, 1),
        confidence=confidence,
        grade=grade,
        buckets=buckets,
        data_points=data_points,
        summary=" ".join(summary_parts),
        recommendations=recs,
    )
