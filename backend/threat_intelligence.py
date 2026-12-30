
"""
CODE HUNTER PHANTOM
Threat Intelligence Engine v1.4

Features:
- IP classification
- Risk scoring
- SSH/HTTP brute-force detection
- Suspicious activity classification
- Attack timeline
- IP-wise attack frequency
- Multiple time windows
"""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress


SSH_THRESHOLD = 3
HTTP_THRESHOLD = 5
HIGH_SEVERITY_THRESHOLD = 3

TIME_WINDOWS = {
    "15_minutes": 15,
    "1_hour": 60,
    "24_hours": 1440
}


def parse_timestamp(value):
    if not value or not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None


def classify_ip(ip):
    try:
        address = ipaddress.ip_address(ip)

        if address.is_loopback:
            return "localhost"

        if address.is_private:
            return "private_network"

        if (
            address.is_reserved
            or address.is_unspecified
            or address.is_link_local
        ):
            return "reserved_or_test"

        return "public_remote"

    except ValueError:
        return "unknown"


def calculate_risk(ssh_attempts, http_attempts, high_events):
    score = 0

    score += min(ssh_attempts * 10, 40)
    score += min(http_attempts * 8, 40)
    score += min(high_events * 5, 30)

    return min(score, 100)


def classify_risk_category(score, ip_class):
    if ip_class in (
        "localhost",
        "private_network",
        "reserved_or_test"
    ):
        return "local_or_test_activity"

    if ip_class == "unknown":
        return "unknown"

    if score >= 70:
        return "critical"

    if score >= 40:
        return "high"

    if score >= 20:
        return "medium"

    return "low"


def classify_threat(ssh_attempts, http_attempts, high_events):

    classifications = []

    if ssh_attempts >= SSH_THRESHOLD:
        classifications.append("ssh_brute_force")

    if http_attempts >= HTTP_THRESHOLD:
        classifications.append("http_brute_force")

    if high_events >= HIGH_SEVERITY_THRESHOLD:
        classifications.append("suspicious_activity")

    if not classifications:
        classifications.append("normal_activity")

    return classifications


def build_attack_timeline(events):

    timeline = []

    for event in sorted(
        events,
        key=lambda item: item.get("created_at") or ""
    ):

        timeline.append({
            "timestamp": event.get("created_at"),
            "source_ip": event.get("source_ip") or "unknown",
            "event_type": event.get("event_type", "unknown"),
            "severity": event.get("severity", "low"),
            "summary": event.get("summary", "")
        })

    return timeline


def calculate_attack_frequency(events):

    frequency = Counter()

    for event in events:
        ip = event.get("source_ip") or "unknown"
        frequency[ip] += 1

    return [
        {
            "source_ip": ip,
            "event_count": count
        }
        for ip, count in frequency.most_common()
    ]


def analyze_window(events):

    threats = []
    recommendations = []

    ip_activity = defaultdict(list)
    event_types = Counter()
    severity_counts = Counter()

    attack_timeline = build_attack_timeline(events)
    attack_frequency = calculate_attack_frequency(events)

    for event in events:

        ip = event.get("source_ip") or "unknown"
        event_type = str(
            event.get("event_type", "unknown")
        ).lower()

        severity = str(
            event.get("severity", "low")
        ).lower()

        ip_activity[ip].append({
            "event_type": event_type,
            "severity": severity
        })

        event_types[event_type] += 1
        severity_counts[severity] += 1

    ip_risk_scores = []

    for ip, activity in ip_activity.items():

        ip_class = classify_ip(ip)

        ssh_attempts = sum(
            item["event_type"] in (
                "ssh_honeypot_login",
                "ssh_honeypot_key"
            )
            for item in activity
        )

        http_attempts = sum(
            item["event_type"] == "http_honeypot_login"
            for item in activity
        )

        high_events = sum(
            item["severity"] in ("high", "critical")
            for item in activity
        )

        risk_score = calculate_risk(
            ssh_attempts,
            http_attempts,
            high_events
        )

        classifications = classify_threat(
            ssh_attempts,
            http_attempts,
            high_events
        )

        risk_category = classify_risk_category(
            risk_score,
            ip_class
        )

        ip_risk_scores.append({
            "source_ip": ip,
            "ip_class": ip_class,
            "risk_score": risk_score,
            "risk_category": risk_category,
            "classifications": classifications,
            "ssh_attempts": ssh_attempts,
            "http_attempts": http_attempts,
            "high_severity_events": high_events,
            "event_count": len(activity)
        })

        if ssh_attempts >= SSH_THRESHOLD:

            threats.append({
                "type": "ssh_brute_force",
                "source_ip": ip,
                "count": ssh_attempts,
                "severity": "high",
                "description": (
                    f"{ssh_attempts} SSH authentication attempts detected."
                )
            })

        if http_attempts >= HTTP_THRESHOLD:

            threats.append({
                "type": "http_brute_force",
                "source_ip": ip,
                "count": http_attempts,
                "severity": "high",
                "description": (
                    f"{http_attempts} HTTP honeypot login attempts detected."
                )
            })

        if high_events >= HIGH_SEVERITY_THRESHOLD:

            threats.append({
                "type": "suspicious_activity",
                "source_ip": ip,
                "count": high_events,
                "severity": "high",
                "description": (
                    f"{high_events} high or critical events detected."
                )
            })

        if ip_class in (
            "localhost",
            "private_network",
            "reserved_or_test"
        ):

            recommendations.append(
                f"Verify internal or test activity from {ip}."
            )

        elif risk_score >= 40:

            recommendations.append(
                f"Prioritize investigation of {ip} "
                f"(risk score: {risk_score}/100)."
            )

    external_threats = [
        threat for threat in threats
        if classify_ip(threat["source_ip"]) == "public_remote"
    ]

    if any(
        item["risk_score"] >= 70
        and item["ip_class"] == "public_remote"
        for item in ip_risk_scores
    ):
        threat_level = "critical"

    elif external_threats:
        threat_level = "high"

    elif threats or severity_counts["medium"] > 0:
        threat_level = "medium"

    else:
        threat_level = "low"

    if not recommendations:
        recommendations.append(
            "Continue monitoring and review new security events."
        )

    return {
        "total_events": len(events),
        "unique_source_ips": len(ip_activity),
        "event_type_counts": dict(event_types),
        "severity_counts": dict(severity_counts),
        "threat_level": threat_level,
        "threat_count": len(threats),
        "threats": threats,
        "ip_risk_scores": sorted(
            ip_risk_scores,
            key=lambda item: item["risk_score"],
            reverse=True
        ),
        "attack_timeline": attack_timeline,
        "attack_frequency": attack_frequency,
        "recommendations": list(dict.fromkeys(recommendations))
    }


def analyze_threats(events):

    now = datetime.now(timezone.utc)

    valid_events = []
    invalid_timestamp_count = 0

    for event in events:

        timestamp = parse_timestamp(
            event.get("created_at")
        )

        if timestamp is None:
            invalid_timestamp_count += 1
            continue

        event_copy = dict(event)
        event_copy["_parsed_timestamp"] = timestamp

        valid_events.append(event_copy)

    window_results = {}

    for window_name, minutes in TIME_WINDOWS.items():

        cutoff = now - timedelta(minutes=minutes)

        filtered_events = [
            {
                key: value
                for key, value in event.items()
                if key != "_parsed_timestamp"
            }
            for event in valid_events
            if cutoff <= event["_parsed_timestamp"] <= now
        ]

        window_results[window_name] = analyze_window(
            filtered_events
        )

    active = window_results["15_minutes"]

    return {
        "status": "ok",
        "engine": "PHANTOM Threat Intelligence v1.4",
        "total_events": len(events),
        "valid_timestamp_events": len(valid_events),
        "invalid_timestamp_events": invalid_timestamp_count,

        "unique_source_ips": active["unique_source_ips"],
        "event_type_counts": active["event_type_counts"],
        "severity_counts": active["severity_counts"],
        "threat_level": active["threat_level"],
        "threat_count": active["threat_count"],
        "threats": active["threats"],
        "ip_risk_scores": active["ip_risk_scores"],
        "attack_timeline": active["attack_timeline"],
        "attack_frequency": active["attack_frequency"],
        "recommendations": active["recommendations"],

        "active_window": "15_minutes",
        "window_results": window_results,
        "analysis_time": now.isoformat()
    }
