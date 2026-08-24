from collections import OrderedDict
from datetime import datetime


def summarize_sessions(records):
    sessions = OrderedDict()

    for r in records:
        s = sessions.get(r.session)
        if s is None:
            s = {
                "session": r.session,
                "src_ip": r.src_ip,
                "username": None,
                "login_success_count": 0,
                "login_failed_count": 0,
                "commands": [],
                "event_count": 0,
                "_timestamps": [],
            }
            sessions[r.session] = s

        s["event_count"] += 1
        s["_timestamps"].append(r.timestamp)

        if r.username is not None:
            s["username"] = r.username

        if r.eventid == "cowrie.login.success":
            s["login_success_count"] += 1
        elif r.eventid == "cowrie.login.failed":
            s["login_failed_count"] += 1
        elif r.eventid == "cowrie.command.input":
            s["commands"].append((r.message or "").removeprefix("CMD: "))

    summaries = []
    for s in sessions.values():
        stamps = sorted(s.pop("_timestamps"))
        start, end = stamps[0], stamps[-1]
        duration = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
        s["start"] = start
        s["end"] = end
        s["duration_seconds"] = round(duration, 3)
        summaries.append(s)

    return summaries
