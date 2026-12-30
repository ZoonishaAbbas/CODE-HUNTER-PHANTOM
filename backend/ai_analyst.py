
import json
from groq import Groq

from config import GROQ_API_KEY, GROQ_MODEL


def rule_based_analysis(events):
    if not events:
        return {
            "status": "ok",
            "provider": "rules",
            "analysis": "No security events available."
        }

    severities = [
        str(e.get("severity", "")).lower()
        for e in events
    ]

    if "critical" in severities:
        priority = "critical"
    elif "high" in severities:
        priority = "high"
    elif "medium" in severities:
        priority = "medium"
    else:
        priority = "low"

    result = {
        "overview": f"{len(events)} security events detected.",
        "suspicious_patterns": [
            "Review repeated login attempts.",
            "Check unusual source IP activity.",
            "Review triggered honeytokens."
        ],
        "priority": priority,
        "recommended_defensive_actions": [
            "Review event logs.",
            "Inspect suspicious activity.",
            "Verify affected decoy services."
        ]
    }

    return {
        "status": "ok",
        "provider": "rules",
        "analysis": json.dumps(result, indent=2)
    }


def analyze_events(events):
    if not events:
        return {
            "status": "ok",
            "analysis": "Abhi koi event available nahi."
        }

    compact = [{
        "id": e.get("id"),
        "time": e.get("created_at"),
        "type": e.get("event_type"),
        "source_ip": e.get("source_ip"),
        "severity": e.get("severity"),
        "summary": e.get("summary"),
        "details": e.get("details")
    } for e in events[:15]]

    prompt = (
        "You are a defensive security analyst for an isolated "
        "deception lab. Analyze these event records. "
        "Do not identify people from IP addresses. "
        "Return concise JSON with keys: overview, "
        "suspicious_patterns, priority "
        "(low/medium/high/critical), "
        "recommended_defensive_actions. "
        "Never suggest retaliation or offensive actions.\n"
        "EVENTS:\n" + json.dumps(compact)
    )

    # Primary: Groq AI
    if GROQ_API_KEY:
        try:
            client = Groq(api_key=GROQ_API_KEY)

            response = client.chat.completions.create(
                model=GROQ_MODEL,
                messages=[
                    {"role": "user", "content": prompt}
                ],
                max_completion_tokens=500,
                reasoning_effort="low"
            )

            return {
                "status": "ok",
                "provider": "groq",
                "model": GROQ_MODEL,
                "analysis": response.choices[0].message.content
            }

        except Exception as exc:
            groq_error = str(exc)
    else:
        groq_error = "Groq API key not configured."

    # Fallback: Rule-based analysis
    result = rule_based_analysis(events)
    result["fallback_reason"] = groq_error

    return result
