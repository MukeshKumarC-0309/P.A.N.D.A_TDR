import pandas as pd

_COWRIE_COLUMNS = ["src_ip", "cowrie_username", "cowrie_timestamp", "cowrie_eventid"]
_WINDOWS_COLUMNS = [
    "src_ip",
    "windows_username",
    "windows_timestamp",
    "windows_event_id",
    "windows_host",
    "windows_logon_type",
]


def build_correlation_frame(cowrie_records, windows_records):
    cowrie_df = pd.DataFrame(
        [
            {
                "src_ip": r.src_ip,
                "cowrie_username": r.username,
                "cowrie_timestamp": r.timestamp,
                "cowrie_eventid": r.eventid,
            }
            for r in cowrie_records
        ],
        columns=_COWRIE_COLUMNS,
    )
    windows_df = pd.DataFrame(
        [
            {
                "src_ip": r.src_ip,
                "windows_username": r.username,
                "windows_timestamp": r.timestamp,
                "windows_event_id": r.event_id,
                "windows_host": r.host,
                "windows_logon_type": r.logon_type,
            }
            for r in windows_records
        ],
        columns=_WINDOWS_COLUMNS,
    )

    merged = cowrie_df.merge(windows_df, on="src_ip", how="outer", indicator=True)

    merged["seen_in_cowrie"] = merged["_merge"].isin(["both", "left_only"])
    merged["seen_in_windows"] = merged["_merge"].isin(["both", "right_only"])
    merged = merged.drop(columns="_merge")

    return merged


IP_WINDOW_SECONDS = 5 * 60


def match_ip_primary(merged, window_seconds=IP_WINDOW_SECONDS):
    both = merged[merged["seen_in_cowrie"] & merged["seen_in_windows"]].copy()

    cowrie_ts = pd.to_datetime(both["cowrie_timestamp"], utc=True, format="ISO8601")
    windows_ts = pd.to_datetime(both["windows_timestamp"], utc=True, format="ISO8601")
    both["time_delta_seconds"] = (cowrie_ts - windows_ts).abs().dt.total_seconds()

    matches = both[both["time_delta_seconds"] <= window_seconds]
    return matches.reset_index(drop=True)


USERNAME_WINDOW_SECONDS = 3 * 60


def _normalize_username(username):
    if username is None:
        return None
    u = username.strip().lower()
    if "\\" in u:
        u = u.rsplit("\\", 1)[-1]
    return u or None


_UF_COWRIE_COLS = [
    "norm_username", "cowrie_username", "cowrie_src_ip",
    "cowrie_timestamp", "cowrie_eventid",
]
_UF_WINDOWS_COLS = [
    "norm_username", "windows_username", "windows_src_ip",
    "windows_timestamp", "windows_event_id", "windows_host", "windows_logon_type",
]


def match_username_fallback(cowrie_records, windows_records, window_seconds=USERNAME_WINDOW_SECONDS):
    cowrie_df = pd.DataFrame(
        [
            {
                "norm_username": _normalize_username(r.username),
                "cowrie_username": r.username,
                "cowrie_src_ip": r.src_ip,
                "cowrie_timestamp": r.timestamp,
                "cowrie_eventid": r.eventid,
            }
            for r in cowrie_records
        ],
        columns=_UF_COWRIE_COLS,
    )
    windows_df = pd.DataFrame(
        [
            {
                "norm_username": _normalize_username(r.username),
                "windows_username": r.username,
                "windows_src_ip": r.src_ip,
                "windows_timestamp": r.timestamp,
                "windows_event_id": r.event_id,
                "windows_host": r.host,
                "windows_logon_type": r.logon_type,
            }
            for r in windows_records
        ],
        columns=_UF_WINDOWS_COLS,
    )

    cowrie_df = cowrie_df[cowrie_df["norm_username"].notna()]
    windows_df = windows_df[windows_df["norm_username"].notna()]

    merged = cowrie_df.merge(windows_df, on="norm_username", how="inner")

    cowrie_ts = pd.to_datetime(merged["cowrie_timestamp"], utc=True, format="ISO8601")
    windows_ts = pd.to_datetime(merged["windows_timestamp"], utc=True, format="ISO8601")
    merged["time_delta_seconds"] = (cowrie_ts - windows_ts).abs().dt.total_seconds()

    matches = merged[
        (merged["time_delta_seconds"] <= window_seconds)
        & (merged["cowrie_src_ip"] != merged["windows_src_ip"])
    ]
    return matches.reset_index(drop=True)


DENY_LIST = frozenset({
    "administrator", "admin", "root", "guest", "user", "test",
    "sysadmin", "operator", "support", "oracle", "ubuntu", "pi",
    "-", "",
})


def _is_denied(norm_username):
    if norm_username is None:
        return True
    if norm_username.endswith("$"):
        return True
    return norm_username in DENY_LIST


def apply_deny_list(matches):
    if matches.empty:
        return matches
    keep = ~matches["norm_username"].map(_is_denied)
    return matches[keep].reset_index(drop=True)


HIGH_TIER_MAX_SECONDS = 180


def _cowrie_commands_by_ip(cowrie_records):
    commands = {}
    for r in cowrie_records:
        if r.eventid == "cowrie.command.input":
            commands.setdefault(r.src_ip, []).append((r.message or "").removeprefix("CMD: "))
    return commands


def assemble_agent_inputs(ip_matches, cowrie_records):
    if ip_matches.empty:
        return []

    commands_by_ip = _cowrie_commands_by_ip(cowrie_records)

    inputs = []
    for src_ip, grp in ip_matches.groupby("src_ip"):
        min_delta = float(grp["time_delta_seconds"].min())
        tightest = grp.loc[grp["time_delta_seconds"].idxmin()]
        inputs.append({
            "match_type": "ip",
            "src_ip": src_ip,
            "cowrie_usernames": sorted(set(grp["cowrie_username"].dropna())),
            "windows_usernames": sorted(set(grp["windows_username"].dropna())),
            "min_time_delta_seconds": min_delta,
            "tier": "high" if min_delta <= HIGH_TIER_MAX_SECONDS else "medium",
            "logon_types": sorted(set(grp["windows_logon_type"].dropna())),
            "commands": commands_by_ip.get(src_ip, []),
            "windows_hosts": sorted(set(grp["windows_host"].dropna())),
            "windows_attempt_count": int(grp["windows_timestamp"].nunique()),
            "cowrie_time": tightest["cowrie_timestamp"],
            "windows_time": tightest["windows_timestamp"],
        })
    return inputs


def assemble_username_fallback_inputs(uf_matches, cowrie_records):
    if uf_matches.empty:
        return []

    commands_by_ip = _cowrie_commands_by_ip(cowrie_records)

    inputs = []
    for norm_user, grp in uf_matches.groupby("norm_username"):
        min_delta = float(grp["time_delta_seconds"].min())
        tightest = grp.loc[grp["time_delta_seconds"].idxmin()]
        cowrie_ips = sorted(set(grp["cowrie_src_ip"].dropna()))
        commands = [c for ip in cowrie_ips for c in commands_by_ip.get(ip, [])]
        inputs.append({
            "match_type": "username",
            "norm_username": norm_user,
            "cowrie_src_ip": tightest["cowrie_src_ip"],
            "windows_src_ip": tightest["windows_src_ip"],
            "cowrie_usernames": sorted(set(grp["cowrie_username"].dropna())),
            "windows_usernames": sorted(set(grp["windows_username"].dropna())),
            "min_time_delta_seconds": min_delta,
            "tier": "low",
            "logon_types": sorted(set(grp["windows_logon_type"].dropna())),
            "commands": commands,
            "windows_hosts": sorted(set(grp["windows_host"].dropna())),
            "windows_attempt_count": int(grp["windows_timestamp"].nunique()),
            "cowrie_time": tightest["cowrie_timestamp"],
            "windows_time": tightest["windows_timestamp"],
        })
    return inputs
