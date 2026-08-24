from cowrie_detector import CowrieRecord

_REQUIRED = ("session", "eventid", "src_ip")


def _clean(value):
    if isinstance(value, list):
        for v in value:
            cleaned = _clean(v)
            if cleaned is not None:
                return cleaned
        return None
    return value if value not in (None, "-", "", "none") else None


def _int_or_none(value):
    value = _clean(value)
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def structure_cowrie_events(rows):
    records = []
    for row in rows:
        if not all(_clean(row.get(field)) is not None for field in _REQUIRED):
            continue
        records.append(
            CowrieRecord(
                session=_clean(row["session"]),
                eventid=_clean(row["eventid"]),
                src_ip=_clean(row["src_ip"]),
                timestamp=row["_time"],
                username=_clean(row.get("username")),
                src_port=_int_or_none(row.get("src_port")),
                password=_clean(row.get("password")),
                message=_clean(row.get("message")),
            )
        )
    return records
