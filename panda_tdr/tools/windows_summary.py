from collections import OrderedDict
from datetime import datetime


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
        if r.host is not None:
            g["hosts"].add(r.host)
        g["_timestamps"].append(r.timestamp)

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
