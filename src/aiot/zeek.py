"""Read Zeek logs (TSV or JSON) into normalised events.

Structural fields (addresses, ports, byte counts, connection state) feed the
deterministic agents. Free-text fields an attacker can set (DNS query names,
DHCP hostnames, HTTP headers, MQTT topics/payloads) are kept separately under
event["untrusted"] so they are labelled untrusted from the moment of ingestion.
"""
from __future__ import annotations

import codecs
import gzip
import json
from datetime import datetime
from pathlib import Path

# Zeek log name -> {zeek field: label carried through the pipeline}
UNTRUSTED_FIELDS = {
    "dns": {"query": "dns.query"},
    "dhcp": {"host_name": "dhcp.host_name", "client_fqdn": "dhcp.client_fqdn"},
    "http": {"host": "http.host", "uri": "http.uri", "user_agent": "http.user_agent"},
    "mqtt_publish": {"topic": "mqtt.topic", "payload": "mqtt.payload"},
    "mqtt_connect": {"client_id": "mqtt.client_id"},
}
KNOWN_LOGS = ["conn", "dns", "dhcp", "http", "mqtt_publish", "mqtt_connect"]


def _num(value, kind=float):
    if value in (None, "", "-"):
        return None
    try:
        out = kind(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if kind is float and out != out:  # NaN
        return None
    return out


def _ts(value):
    """Epoch seconds, or ISO-8601 (LogAscii::json_timestamps=JSON::TS_ISO8601)."""
    out = _num(value)
    if out is not None or not isinstance(value, str):
        return out
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def read_log(path: str | Path) -> list[dict]:
    path = Path(path)
    rows: list[dict] = []
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    if not lines:
        return rows
    if lines[0].lstrip().startswith("{"):  # JSON logs (LogAscii::use_json=T)
        for line in lines:
            if line.strip():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a truncated last line from a live log must not abort the run
                if isinstance(obj, dict):
                    rows.append(obj)
        return rows

    sep, fields, unset, empty = "\t", None, "-", "(empty)"
    for line in lines:
        if line.startswith("#separator"):
            sep = codecs.decode(line.split(" ", 1)[1], "unicode_escape")
        elif line.startswith("#unset_field"):
            unset = line.split(sep, 1)[1]
        elif line.startswith("#empty_field"):
            empty = line.split(sep, 1)[1]
        elif line.startswith("#fields"):
            fields = line.split(sep)[1:]
        elif line.startswith("#") or not line:
            continue
        elif fields:
            values = line.split(sep)
            row = {}
            for key, val in zip(fields, values):
                row[key] = None if val == unset else ("" if val == empty else val)
            rows.append(row)
    return rows


def normalise(log: str, row: dict) -> dict | None:
    ts = _ts(row.get("ts"))
    if ts is None:
        return None
    event = {"ts": ts, "log": log, "src": row.get("id.orig_h"), "dst": row.get("id.resp_h"),
             "dst_port": _num(row.get("id.resp_p"), int), "untrusted": {}}
    if log == "conn":
        event.update(proto=row.get("proto"), service=row.get("service"),
                     duration=_num(row.get("duration")),
                     orig_bytes=_num(row.get("orig_bytes"), int) or 0,
                     resp_bytes=_num(row.get("resp_bytes"), int) or 0,
                     conn_state=row.get("conn_state"))
    if log == "dhcp":
        event["src"] = row.get("assigned_addr") or row.get("client_addr")
        event["dst"] = row.get("server_addr")
    for zeek_field, label in UNTRUSTED_FIELDS.get(log, {}).items():
        value = row.get(zeek_field)
        if value:
            event["untrusted"][label] = str(value)
    return event


def load_dir(directory: str | Path) -> list[dict]:
    directory = Path(directory)
    events = []
    if not directory.is_dir():
        raise FileNotFoundError(f"log directory not found: {directory}")
    for log in KNOWN_LOGS:
        paths = sorted(set(directory.glob(f"{log}*.log")) | set(directory.glob(f"{log}*.log.gz")))
        for path in paths:
            base = path.name.split(".")[0]
            if base != log:
                continue  # don't let "dns" also match a hypothetical "dnsx.log"
            for row in read_log(path):
                event = normalise(log, row)
                if event:
                    events.append(event)
    events.sort(key=lambda e: e["ts"])
    return events


def write_tsv(path: str | Path, log: str, fields: list[str], rows: list[dict]) -> None:
    """Write a minimal Zeek-format TSV log (used by the synthetic generator)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as fh:
        fh.write("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
                 f"#unset_field\t-\n#path\t{log}\n")
        fh.write("#fields\t" + "\t".join(fields) + "\n")
        for row in rows:
            cells = []
            for f in fields:
                v = row.get(f)
                cells.append("-" if v is None else str(v).replace("\t", " ").replace("\n", " "))
            fh.write("\t".join(cells) + "\n")
