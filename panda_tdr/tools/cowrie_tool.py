import json
from dataclasses import asdict

from crewai.tools import tool

from cowrie_detector import parse_lines

from .session_summary import summarize_sessions


@tool("Parse Cowrie honeypot log")
def parse_cowrie_log(log_path: str) -> str:
    """Parse a Cowrie log file (one JSON event per line) and return every event as JSON."""
    try:
        with open(log_path, encoding="utf-8") as f:
            records, skipped = parse_lines(f)
    except FileNotFoundError:
        return json.dumps({"error": f"log file not found: {log_path}"})

    payload = {
        "total_events": len(records) + skipped,
        "parsed": len(records),
        "skipped": skipped,
        "records": [asdict(r) for r in records],
    }
    return json.dumps(payload)


@tool("Summarize Cowrie honeypot log by session")
def summarize_cowrie_sessions(log_path: str) -> str:
    """Parse a Cowrie log file and return one JSON summary per SSH session, with success and failed login counts kept separate."""
    try:
        with open(log_path, encoding="utf-8") as f:
            records, skipped = parse_lines(f)
    except FileNotFoundError:
        return json.dumps({"error": f"log file not found: {log_path}"})

    sessions = summarize_sessions(records)
    payload = {
        "total_events": len(records),
        "session_count": len(sessions),
        "skipped": skipped,
        "sessions": sessions,
    }
    return json.dumps(payload)
