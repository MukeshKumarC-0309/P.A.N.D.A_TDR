import os
import random
import time

import splunklib.client as client
import splunklib.results as results
from splunklib.binding import AuthenticationError

DEFAULT_EARLIEST = "-90d"


_RETRYABLE = (AuthenticationError, ConnectionError, TimeoutError)
_MAX_ATTEMPTS = 5
_BASE_DELAY = 1.0
_MAX_DELAY = 30.0


def _connect_once():
    verify = os.getenv("SPLUNK_VERIFY", "false").lower() == "true"
    return client.connect(
        host=os.getenv("SPLUNK_HOST", "localhost"),
        port=int(os.getenv("SPLUNK_PORT", "8089")),
        username=os.getenv("SPLUNK_USER"),
        password=os.getenv("SPLUNK_PASSWORD"),
        scheme="https",
        verify=verify,
    )


def get_service(max_attempts=_MAX_ATTEMPTS, base_delay=_BASE_DELAY, max_delay=_MAX_DELAY):
    last_err = None
    for attempt in range(max_attempts):
        try:
            return _connect_once()
        except _RETRYABLE as err:
            last_err = err
            if attempt == max_attempts - 1:
                break
            delay = min(base_delay * (2 ** attempt), max_delay)
            delay += random.uniform(0, delay * 0.25)
            time.sleep(delay)
    raise last_err


def run_search(spl, earliest=DEFAULT_EARLIEST, latest="now", service=None):
    service = service or get_service()

    stripped = spl.lstrip()
    if not stripped.startswith("|") and not stripped.lower().startswith("search"):
        spl = "search " + spl

    stream = service.jobs.oneshot(
        spl,
        earliest_time=earliest,
        latest_time=latest,
        output_mode="json",
        count=0,
    )
    return [dict(row) for row in results.JSONResultsReader(stream) if isinstance(row, dict)]


FAILED_LOGIN_SPL = (
    "index=main EventCode=4625 "
    "| stats count by Account_Name, Source_Network_Address"
)

FAILED_LOGIN_RAW_SPL = (
    "index=main EventCode=4625 "
    "| table _time, Account_Name, Source_Network_Address, host, Logon_Type"
)

LOGON_PROCESS_SPL = (
    "index=main (EventCode=4624 OR EventCode=4688) earliest=0 "
    "| transaction maxspan=10m maxevents=2 "
    "| table _time, EventCode, duration"
)


def get_failed_logins_raw(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(FAILED_LOGIN_RAW_SPL, earliest=earliest, latest=latest, service=service)


def get_failed_login_counts(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(FAILED_LOGIN_SPL, earliest=earliest, latest=latest, service=service)


def get_logon_process_transactions(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(LOGON_PROCESS_SPL, earliest=earliest, latest=latest, service=service)


COWRIE_RAW_SPL = (
    "index=main sourcetype=_json eventid=cowrie.* "
    "| table _time, eventid, session, src_ip, src_port, username, password, message"
)


def get_cowrie_events_raw(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(COWRIE_RAW_SPL, earliest=earliest, latest=latest, service=service)


ACCOUNT_CREATED_RAW_SPL = (
    "index=main EventCode=4720 "
    "| table _time, host, Account_Name"
)


def get_account_creations_raw(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(ACCOUNT_CREATED_RAW_SPL, earliest=earliest, latest=latest, service=service)


SUCCESS_LOGON_RAW_SPL = (
    "index=main EventCode=4624 Logon_Type=3 "
    "| table _time, Account_Name, Source_Network_Address, host, Logon_Type"
)


def get_successful_logons_raw(service=None, earliest=DEFAULT_EARLIEST, latest="now"):
    return run_search(SUCCESS_LOGON_RAW_SPL, earliest=earliest, latest=latest, service=service)
