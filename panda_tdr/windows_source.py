from panda_tdr.splunk_client import get_failed_logins_raw, DEFAULT_EARLIEST
from panda_tdr.windows_records import structure_failed_logins


def get_windows_records(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    rows = get_failed_logins_raw(service=service, earliest=earliest, latest=latest)
    return structure_failed_logins(rows)
