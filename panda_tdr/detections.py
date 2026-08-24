from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional


@dataclass(frozen=True)
class SourceRollup:
    src_ip: str
    attempts: int
    distinct_accounts: int
    max_single_account: int
    worst_account: str
    accounts: tuple
    hosts: tuple
    first_seen: str
    last_seen: str
    span_seconds: float


def roll_up_by_source(windows_records):
    per_ip = {}
    for r in windows_records:
        if not r.src_ip:
            continue
        g = per_ip.setdefault(r.src_ip, {"accounts": {}, "hosts": set(), "stamps": []})
        g["accounts"][r.username] = g["accounts"].get(r.username, 0) + 1
        g["stamps"].append(r.timestamp)
        if r.host:
            g["hosts"].add(r.host)

    rollups = []
    for src_ip, g in per_ip.items():
        stamps = sorted(g["stamps"])
        span = (datetime.fromisoformat(stamps[-1]) - datetime.fromisoformat(stamps[0])).total_seconds()
        worst = max(g["accounts"], key=g["accounts"].get)
        rollups.append(
            SourceRollup(
                src_ip=src_ip,
                attempts=sum(g["accounts"].values()),
                distinct_accounts=len(g["accounts"]),
                max_single_account=max(g["accounts"].values()),
                worst_account=str(worst) if worst is not None else "unknown",
                accounts=tuple(sorted(str(a) for a in g["accounts"])),
                hosts=tuple(sorted(g["hosts"])),
                first_seen=stamps[0],
                last_seen=stamps[-1],
                span_seconds=round(span, 3),
            )
        )
    return rollups


_LOOPBACK = frozenset({"::1", "127.0.0.1"})

BRUTE_MIN_ATTEMPTS_PER_ACCOUNT = 5
SPRAY_MIN_ACCOUNTS = 5
SPRAY_MAX_ATTEMPTS_PER_ACCOUNT = 3


@dataclass(frozen=True)
class Detection:
    detection_type: str
    src_ip: str
    reason: str
    rollup: SourceRollup


def classify(rollup) -> Optional[Detection]:
    if rollup.src_ip in _LOOPBACK:
        return None

    if rollup.max_single_account >= BRUTE_MIN_ATTEMPTS_PER_ACCOUNT:
        return Detection(
            detection_type="brute_force",
            src_ip=rollup.src_ip,
            reason=(f"{rollup.max_single_account} failed logons against a single account "
                    f"('{rollup.worst_account}') from {rollup.src_ip} - sustained "
                    f"credential guessing against one target."),
            rollup=rollup,
        )

    if (rollup.distinct_accounts >= SPRAY_MIN_ACCOUNTS
            and rollup.max_single_account <= SPRAY_MAX_ATTEMPTS_PER_ACCOUNT):
        return Detection(
            detection_type="password_spray",
            src_ip=rollup.src_ip,
            reason=(f"{rollup.distinct_accounts} accounts targeted from {rollup.src_ip} "
                    f"with <= {rollup.max_single_account} attempt(s) each - broad, shallow "
                    f"guessing consistent with lockout-evasive password spraying."),
            rollup=rollup,
        )

    return None


def detect_failed_login_attacks(windows_records):
    return [d for d in (classify(ru) for ru in roll_up_by_source(windows_records)) if d]


HIGH_VOLUME_ATTEMPTS = 20


def assess_severity(detection) -> str:
    if detection.rollup.attempts >= HIGH_VOLUME_ATTEMPTS:
        return "high"
    return "medium"


_BUILTIN_ACCOUNTS = frozenset({"defaultuser0", "wdagutilityaccount", "defaultaccount"})


@dataclass(frozen=True)
class AccountCreationDetection:
    new_account: str
    creator: str
    host: str
    timestamp: str
    severity: str = "high"


def _account_pair(account_name):
    vals = account_name if isinstance(account_name, list) else [account_name]
    vals = [v for v in vals if v not in (None, "-", "", "none")]
    if len(vals) >= 2:
        return vals[0], vals[1]
    if len(vals) == 1:
        return None, vals[0]
    return None, None


def _is_system_creator(creator):
    return creator is None or creator.endswith("$") or creator.upper() == "SYSTEM"


def detect_account_creations(rows):
    dets = []
    for row in rows:
        creator, new_account = _account_pair(row.get("Account_Name"))
        if new_account is None:
            continue
        if _is_system_creator(creator) or new_account.lower() in _BUILTIN_ACCOUNTS:
            continue
        dets.append(
            AccountCreationDetection(
                new_account=new_account,
                creator=creator,
                host=row.get("host") or "unknown",
                timestamp=row.get("_time"),
            )
        )
    return dets


CHAIN_MIN_FAILURES = 3
PERSIST_WINDOW_SECONDS = 3600


def _to_dt(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


@dataclass(frozen=True)
class MultiStageChain:
    src_ip: str
    account: str
    host: str
    failure_count: int
    first_failure: str
    success_time: str
    created_accounts: tuple
    creators: tuple
    creation_time: Optional[str]
    severity: str = "high"

    @property
    def stage_count(self):
        return 3 if self.created_accounts else 2


def detect_multistage_chains(failed_records, success_records, creations):
    chains = []
    for succ in success_records:
        if not succ.src_ip or not succ.username:
            continue
        st = _to_dt(succ.timestamp)

        fails = [
            f for f in failed_records
            if f.src_ip == succ.src_ip and f.username == succ.username
            and _to_dt(f.timestamp) <= st
        ]
        if len(fails) < CHAIN_MIN_FAILURES:
            continue

        posts = [
            c for c in creations
            if c.host == succ.host
            and st < _to_dt(c.timestamp) <= st + timedelta(seconds=PERSIST_WINDOW_SECONDS)
        ]

        earliest_fail = min(fails, key=lambda f: _to_dt(f.timestamp))
        earliest_post = min(posts, key=lambda c: _to_dt(c.timestamp), default=None)
        chains.append(
            MultiStageChain(
                src_ip=succ.src_ip,
                account=succ.username,
                host=succ.host or "unknown",
                failure_count=len(fails),
                first_failure=earliest_fail.timestamp,
                success_time=succ.timestamp,
                created_accounts=tuple(c.new_account for c in posts),
                creators=tuple(sorted({c.creator for c in posts})),
                creation_time=earliest_post.timestamp if earliest_post else None,
            )
        )
    return chains
