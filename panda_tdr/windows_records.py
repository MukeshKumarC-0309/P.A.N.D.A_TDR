from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass(frozen=True)
class WindowsRecord:
    timestamp: str
    event_id: str
    src_ip: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    logon_type: Optional[str] = None


def _clean(value):
    return value if value not in (None, "-", "") else None


def _real_username(account_name):
    candidates = account_name if isinstance(account_name, list) else [account_name]
    for name in candidates:
        cleaned = _clean(name)
        if cleaned is not None:
            return cleaned
    return None


def structure_failed_logins(rows):
    return [
        WindowsRecord(
            timestamp=row["_time"],
            event_id="4625",
            src_ip=_clean(row.get("Source_Network_Address")),
            username=_real_username(row.get("Account_Name")),
            host=_clean(row.get("host")),
            logon_type=_clean(row.get("Logon_Type")),
        )
        for row in rows
    ]


def structure_successful_logins(rows):
    return [
        WindowsRecord(
            timestamp=row["_time"],
            event_id="4624",
            src_ip=_clean(row.get("Source_Network_Address")),
            username=_real_username(row.get("Account_Name")),
            host=_clean(row.get("host")),
            logon_type=_clean(row.get("Logon_Type")),
        )
        for row in rows
    ]


def summarize_failed_logins(records):
    groups = OrderedDict()

    for r in records:
        key = (r.src_ip, r.username)
        g = groups.get(key)
        if g is None:
            g = {
                "src_ip": r.src_ip,
                "username": r.username,
                "attempt_count": 0,
                "hosts": set(),
                "_timestamps": [],
            }
            groups[key] = g

        g["attempt_count"] += 1
        g["_timestamps"].append(r.timestamp)
        if r.host:
            g["hosts"].add(r.host)

    summaries = []
    for g in groups.values():
        stamps = sorted(g.pop("_timestamps"))
        first, last = stamps[0], stamps[-1]
        span = (datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds()
        g["first_seen"] = first
        g["last_seen"] = last
        g["span_seconds"] = round(span, 3)
        g["hosts"] = sorted(g["hosts"])
        summaries.append(g)

    return summaries
