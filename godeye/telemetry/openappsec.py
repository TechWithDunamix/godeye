"""open-appsec security events: parsing the formats its Log Triggers send, and mapping their fields onto GodEye's columns.

Field names follow open-appsec's Events/Logs Schema (https://docs.openappsec.io/references/events-logs-schema), which uses
camelCase in syslog and CEF (``eventReferenceId``) and lowercase in its own log view (``eventreferenceid``); both are accepted.
Syslog lines are RFC 5424 with space-separated ``key='value'`` pairs; CEF lines are ``CEF:0|Check Point|<product>|…|<name>|
<severity>|`` followed by ``key=value`` pairs. Nothing is invented: a field open-appsec didn't send stays empty, and every field
it did send is kept in ``fields_raw`` along with the line itself.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from godeye.core.clock import parse

SYSLOG_PAIR = re.compile(r"(\w+)='((?:[^'\\]|\\.)*)'")
CEF_PAIR = re.compile(r"(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|$)")
SYSLOG_HEAD = re.compile(r"^<(\d+)>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)")

#: column ← open-appsec field (by its lowercase name)
COLUMNS = {
    "event_reference_id": "eventreferenceid",
    "event_name": "eventname",
    "severity": "eventseverity",
    "priority": "eventpriority",
    "confidence": "eventconfidence",
    "action": "securityaction",
    "incident_type": "waapincidenttype",
    "incident_details": "waapincidentdetails",
    "source_ip": "sourceip",
    "source_port": "sourceport",
    "source_country": "sourcecountryname",
    "source_identifier": "httpsourceid",
    "destination_ip": "destinationip",
    "destination_port": "destinationport",
    "host": "httphostname",
    "http_method": "httpmethod",
    "uri_path": "httpuripath",
    "uri_query": "httpuriquery",
    "asset_name": "assetname",
    "practice_type": "practicetype",
    "practice_subtype": "practicesubtype",
    "practice_name": "practicename",
    "rule_id": "ruleid",
    "matched_location": "matchedlocation",
    "matched_parameter": "matchedparameter",
    "matched_sample": "matchedsample",
    "match_reason": "matchreason",
    "found_indicators": "waapfoundindicators",
}
INTEGERS = {"source_port", "destination_port"}
#: Columns that are short strings in the database, and how long they may be
LIMITS = {
    "event_reference_id": 128,
    "event_name": 255,
    "severity": 32,
    "priority": 32,
    "confidence": 32,
    "action": 32,
    "incident_type": 128,
    "source_ip": 64,
    "source_country": 64,
    "source_identifier": 255,
    "destination_ip": 64,
    "host": 255,
    "http_method": 16,
    "asset_name": 255,
    "practice_type": 128,
    "practice_subtype": 128,
    "practice_name": 255,
    "rule_id": 128,
    "matched_location": 255,
    "matched_parameter": 255,
}
TIME_FIELDS = ("eventtime", "timestamp", "time", "rt")


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def parse_line(line: str) -> tuple[str, dict[str, Any], datetime | None]:
    """``(format, fields, time)`` for one line as open-appsec writes it: JSON, CEF or syslog."""
    text = line.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            return "json", data, None
    cef_at = text.find("CEF:")
    if cef_at >= 0:
        header = text[cef_at:].split("|", 7)
        fields: dict[str, Any] = {}
        if len(header) >= 7:
            fields.update({"cefDeviceProduct": header[2], "eventName": header[5], "cefSeverity": header[6]})
            extension = header[7] if len(header) > 7 else ""
            fields.update({k: _unescape(v.strip()) for k, v in CEF_PAIR.findall(extension)})
        return "cef", fields, None
    fields = {k: _unescape(v) for k, v in SYSLOG_PAIR.findall(text)}
    moment = None
    head = SYSLOG_HEAD.match(text)
    if head:
        fields.setdefault("syslogHost", head.group(4))
        fields.setdefault("syslogApp", head.group(5))
        try:
            moment = parse(head.group(3))
        except ValueError:
            moment = None
    if "title" in fields:
        fields.setdefault("eventName", fields["title"])
    return "syslog", fields, moment


def normalise(fields: dict[str, Any]) -> dict[str, Any]:
    """GodEye's columns from open-appsec's fields (either case)."""
    lower = {str(k).lower(): v for k, v in fields.items()}
    out: dict[str, Any] = {}
    for column, name in COLUMNS.items():
        value = lower.get(name)
        if value in (None, ""):
            continue
        if column in INTEGERS:
            try:
                value = int(value)
            except (TypeError, ValueError):
                continue
        elif isinstance(value, (list, dict)):
            value = json.dumps(value)
        else:
            value = str(value)
        if column in LIMITS:
            value = value[: LIMITS[column]]
        out[column] = value
    if "severity" not in out and lower.get("cefseverity"):
        out["severity"] = str(lower["cefseverity"])[:32]  # CEF carries it in the header
    return out


def time_of(fields: dict[str, Any]) -> datetime | None:
    lower = {str(k).lower(): v for k, v in fields.items()}
    for name in TIME_FIELDS:
        value = lower.get(name)
        if isinstance(value, str) and value:
            try:
                return parse(value)
            except ValueError:
                continue
    return None


def fingerprint(fields: dict[str, Any], raw: str) -> str:
    """A stable id for an event: its eventReferenceId when it has one, otherwise its raw line."""
    lower = {str(k).lower(): v for k, v in fields.items()}
    reference = lower.get("eventreferenceid")
    basis = f"ref:{reference}" if reference else f"raw:{raw.strip()}"
    return hashlib.sha256(basis.encode()).hexdigest()[:40]
