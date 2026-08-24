from panda_tdr.splunk_client import get_cowrie_events_raw, DEFAULT_EARLIEST
from panda_tdr.cowrie_records import structure_cowrie_events


def get_cowrie_records(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    rows = get_cowrie_events_raw(service=service, earliest=earliest, latest=latest)
    return structure_cowrie_events(rows)
