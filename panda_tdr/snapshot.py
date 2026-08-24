import json
import pathlib

from panda_tdr.cowrie_records import structure_cowrie_events
from panda_tdr.windows_records import structure_failed_logins, structure_successful_logins

DEFAULT_SNAPSHOT = pathlib.Path(__file__).resolve().parent.parent / "test_data" / "splunk_snapshot.json"


def load_snapshot(path=DEFAULT_SNAPSHOT):
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    return {
        "cowrie": structure_cowrie_events(data["cowrie"]),
        "failed": structure_failed_logins(data["failed_logins"]),
        "success": structure_successful_logins(data["successful_logons"]),
        "creation_rows": data["account_creations"],
    }
