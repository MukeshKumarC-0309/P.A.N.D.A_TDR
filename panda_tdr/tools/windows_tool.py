import json
from dataclasses import asdict

from crewai.tools import tool

from panda_tdr.windows_source import get_windows_records
from panda_tdr.tools.windows_summary import summarize_failed_logins


@tool("Pull Windows failed-login events")
def get_windows_failed_logins(earliest: str = "-90d") -> str:
    """Pull Windows failed logins (Event ID 4625) from Splunk as JSON. earliest is a Splunk time modifier like -90d."""
    try:
        records = get_windows_records(earliest=earliest)
    except Exception as e:
        return json.dumps({"error": f"Splunk pull failed: {type(e).__name__}: {e}"})

    payload = {
        "total_events": len(records),
        "records": [asdict(r) for r in records],
    }
    return json.dumps(payload)


@tool("Summarize Windows failed logins by source IP and username")
def summarize_windows_failed_logins(earliest: str = "-90d") -> str:
    """Pull Windows failed logins (Event ID 4625) from Splunk and group them by source IP and username. earliest is a Splunk time modifier like -90d."""
    try:
        records = get_windows_records(earliest=earliest)
    except Exception as e:
        return json.dumps({"error": f"Splunk pull failed: {type(e).__name__}: {e}"})

    groups = summarize_failed_logins(records)
    payload = {
        "total_events": len(records),
        "group_count": len(groups),
        "groups": groups,
    }
    return json.dumps(payload)
