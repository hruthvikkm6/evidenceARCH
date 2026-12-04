"""Compare parser output from real VM hives with the actions you performed.

Forensic validation (allocation Section 2D). You perform known actions in a
controlled Windows VM, write them down in an expectations file, export the
hives, then run:

    python -I backend/registry_parser/validate_vm.py \\
        --hives path/to/exported_hives --expected expected.json --out results.md

``-I`` (isolated mode) is supported: the script adds its own ``backend``
folder to the import path and needs no network access. Only ``regipy`` must be
installed (``pip install -r backend/registry_parser/requirements.txt``).

Get a starting expectations file with ``--template expected.json``.

Expectations file (JSON)::

    {
      "scenario_notes": "free text, copied into the report",
      "expectations": [
        {
          "id": "S1-USB-1",
          "scenario": "Scenario 1: USB",
          "description": "SanDisk stick connected for the first time",
          "artifact_type": "USB_STORAGE_DEVICE",
          "match": {"device_identifier": "4C5300012311", "extracted_data.vendor": "SanDisk"},
          "expected_time": "2026-12-05T10:15:00Z",
          "time_tolerance_seconds": 300
        }
      ]
    }

``match`` keys are record fields; use ``extracted_data.<name>`` for artifact
fields. A plain key means case-insensitive equality; ``<key>__contains`` means
case-insensitive substring. ``expected_time`` is optional and is compared with
``event_timestamp``, or with ``extracted_data.<time_field>`` if
``"time_field"`` is given. Times without an offset are treated as UTC.

Result per expectation:

    MATCH            record found, and time within tolerance (if a time was expected)
    TIME_MISMATCH    record found, time outside tolerance
    NO_TIMESTAMP     record found, but the parser gave no time to compare
    MISSING          no record matched

Set ``"expect_absent": true`` for an action the artifact should NOT record
(e.g. a program started from cmd.exe is normally absent from UserAssist):

    ABSENT_AS_EXPECTED   no record matched, as expected
    UNEXPECTED           a record matched although none was expected
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

if __package__ in (None, ""):
    # Run as a script (also under ``python -I``): make ``registry_parser`` importable.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from registry_parser import RegistryParser, RegistryParserError  # noqa: E402
else:
    from . import RegistryParser, RegistryParserError

DEFAULT_TOLERANCE_SECONDS = 300
RESULTS = ("MATCH", "TIME_MISMATCH", "NO_TIMESTAMP", "MISSING", "ABSENT_AS_EXPECTED", "UNEXPECTED")
PASSING = {"MATCH", "ABSENT_AS_EXPECTED"}

TEMPLATE = {
    "scenario_notes": (
        "VM: Windows 11 23H2, snapshot 'clean' restored before each scenario. "
        "Times are UTC, read from the host clock. Replace every <...> value."
    ),
    "expectations": [
        {"id": "S1-USB-1", "scenario": "Scenario 1: USB storage",
         "description": "Known USB stick connected for the first time",
         "artifact_type": "USB_STORAGE_DEVICE",
         "match": {"device_identifier": "<USB serial without &0>", "extracted_data.vendor": "<vendor>"},
         "expected_time": "<first plug-in time, UTC>", "time_tolerance_seconds": 300},
        {"id": "S1-USB-2", "scenario": "Scenario 1: USB storage",
         "description": "Same stick removed (last removal time)",
         "artifact_type": "USB_STORAGE_DEVICE",
         "match": {"device_identifier": "<USB serial without &0>"},
         "time_field": "last_removal_utc", "expected_time": "<removal time, UTC>"},
        {"id": "S2-EXEC-1", "scenario": "Scenario 2: program execution",
         "description": "Notepad started from the Start menu",
         "artifact_type": "USERASSIST_ENTRY",
         "match": {"extracted_data.program__contains": "notepad.exe"},
         "expected_time": "<launch time, UTC>"},
        {"id": "S2-EXEC-2", "scenario": "Scenario 2: program execution",
         "description": "Notepad last execution recorded by BAM",
         "artifact_type": "BAM_ENTRY",
         "match": {"extracted_data.program_path__contains": "notepad.exe"},
         "expected_time": "<launch time, UTC>"},
        {"id": "S2-EXEC-3", "scenario": "Scenario 2: program execution",
         "description": "calc.exe started from cmd.exe (expected to be absent from UserAssist)",
         "artifact_type": "USERASSIST_ENTRY",
         "match": {"extracted_data.program__contains": "calc"}, "expect_absent": True},
        {"id": "S2-PERSIST-1", "scenario": "Scenario 2: persistence",
         "description": "Run value 'TestUpdater' added for the user",
         "artifact_type": "AUTORUN_ENTRY",
         "match": {"extracted_data.entry_name": "TestUpdater", "extracted_data.scope": "this_user"}},
        {"id": "S3-DOC-1", "scenario": "Scenario 3: document activity",
         "description": "report.docx opened from Explorer (most recent .docx)",
         "artifact_type": "RECENT_DOC",
         "match": {"extracted_data.file_name": "report.docx", "extracted_data.extension_list": ".docx"},
         "expected_time": "<open time, UTC>", "time_tolerance_seconds": 600},
        {"id": "S3-SYS-1", "scenario": "Scenario 3: system configuration",
         "description": "Time zone changed to India Standard Time",
         "artifact_type": "SYSTEM_INFO",
         "match": {"extracted_data.info_category": "time_zone",
                   "extracted_data.time_zone_key_name": "India Standard Time"}},
    ],
}


@dataclass
class Outcome:
    expectation: dict
    result: str
    record: dict | None
    parser_time: datetime | None
    delta_seconds: float | None
    note: str = ""


# --- loading -----------------------------------------------------------------

def _parse_time(value: Any) -> datetime | None:
    if not value or not isinstance(value, str) or value.startswith("<"):
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        result = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"Bad timestamp {value!r}: use ISO-8601, e.g. 2026-12-05T10:15:00Z")
    return result if result.tzinfo else result.replace(tzinfo=timezone.utc)


def load_expectations(path: str) -> tuple[str, list[dict]]:
    with open(path, encoding="utf-8") as fh:
        payload = json.load(fh)
    items = payload.get("expectations") if isinstance(payload, dict) else payload
    if not isinstance(items, list) or not items:
        raise ValueError("Expectations file must contain a non-empty 'expectations' list.")
    seen = set()
    for i, item in enumerate(items):
        for required in ("id", "artifact_type", "match"):
            if required not in item:
                raise ValueError(f"Expectation #{i + 1} is missing '{required}'.")
        if item["id"] in seen:
            raise ValueError(f"Duplicate expectation id {item['id']!r}.")
        seen.add(item["id"])
        if not isinstance(item["match"], dict) or not item["match"]:
            raise ValueError(f"Expectation {item['id']!r}: 'match' must be a non-empty object.")
        _parse_time(item.get("expected_time"))  # validate early
    notes = payload.get("scenario_notes", "") if isinstance(payload, dict) else ""
    return notes, items


def is_hive(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"regf"
    except OSError:
        return False


def parse_folder(folder: str, case_id: str = "vm-validation") -> tuple[list[dict], list[dict]]:
    """Parse every hive in ``folder`` (non-recursive). Returns (records, per-hive summaries)."""
    if not os.path.isdir(folder):
        raise FileNotFoundError(f"Hive folder not found: {folder}")
    parser = RegistryParser()
    records, hives = [], []
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if not os.path.isfile(path) or not is_hive(path):
            continue  # skips .LOG1/.LOG2 and other files
        summary = {"file": name, "hive_type": None, "records": 0, "status": "ok", "warnings": []}
        try:
            got, report = parser.parse_with_report(case_id=case_id, file_id=name, source_file=name,
                                                   working_copy_path=path)
            summary.update(hive_type=report.hive_type, records=len(got), warnings=report.warnings,
                           artifact_errors=report.artifact_errors, is_dirty=report.is_dirty)
            records.extend(got)
        except RegistryParserError as exc:
            summary.update(status=f"{type(exc).__name__}: {exc}")
        hives.append(summary)
    if not hives:
        raise FileNotFoundError(f"No Registry hive files (regf signature) found in {folder}")
    return records, hives


# --- matching ----------------------------------------------------------------

def _field(record: dict, dotted: str) -> Any:
    value: Any = record
    for part in dotted.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _matches(record: dict, criteria: dict) -> bool:
    for key, wanted in criteria.items():
        contains = key.endswith("__contains")
        actual = _field(record, key[: -len("__contains")] if contains else key)
        if actual is None:
            return False
        a, w = str(actual).lower(), str(wanted).lower()
        if (w not in a) if contains else (a != w):
            return False
    return True


def _record_time(record: dict, time_field: str | None) -> datetime | None:
    raw = _field(record, f"extracted_data.{time_field}") if time_field else record.get("event_timestamp")
    try:
        return _parse_time(raw)
    except ValueError:
        return None


def evaluate(expectations: list[dict], records: list[dict]) -> list[Outcome]:
    outcomes = []
    for exp in expectations:
        candidates = [r for r in records if r["artifact_type"] == exp["artifact_type"] and _matches(r, exp["match"])]
        if exp.get("expect_absent"):
            if candidates:
                outcomes.append(Outcome(exp, "UNEXPECTED", candidates[0], _record_time(candidates[0], exp.get("time_field")), None))
            else:
                outcomes.append(Outcome(exp, "ABSENT_AS_EXPECTED", None, None, None))
            continue
        if not candidates:
            outcomes.append(Outcome(exp, "MISSING", None, None, None))
            continue
        expected = _parse_time(exp.get("expected_time"))
        tolerance = float(exp.get("time_tolerance_seconds", DEFAULT_TOLERANCE_SECONDS))
        time_field = exp.get("time_field")
        if expected is None:
            best = candidates[0]
            outcomes.append(Outcome(exp, "MATCH", best, _record_time(best, time_field), None,
                                    note=f"{len(candidates)} matching record(s)" if len(candidates) > 1 else ""))
            continue
        timed = [(r, _record_time(r, time_field)) for r in candidates]
        with_time = [(r, t) for r, t in timed if t is not None]
        if not with_time:
            outcomes.append(Outcome(exp, "NO_TIMESTAMP", candidates[0], None, None))
            continue
        best, best_time = min(with_time, key=lambda rt: abs((rt[1] - expected).total_seconds()))
        delta = (best_time - expected).total_seconds()
        result = "MATCH" if abs(delta) <= tolerance else "TIME_MISMATCH"
        outcomes.append(Outcome(exp, result, best, best_time, delta))
    return outcomes


# --- reporting -----------------------------------------------------------------

def _fmt_time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else ""


def _fmt_delta(seconds: float | None) -> str:
    if seconds is None:
        return ""
    sign = "+" if seconds >= 0 else "-"
    seconds = abs(int(round(seconds)))
    return f"{sign}{seconds // 60}m{seconds % 60:02d}s"


def _md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def summary_rows(outcomes: list[Outcome], records: list[dict]) -> list[dict]:
    extracted = Counter(r["artifact_type"] for r in records)
    types = sorted({o.expectation["artifact_type"] for o in outcomes} | set(extracted))
    rows = []
    for t in types:
        mine = [o for o in outcomes if o.expectation["artifact_type"] == t]
        counts = Counter(o.result for o in mine)
        rows.append({"artifact_type": t, "records_extracted": extracted.get(t, 0), "expected": len(mine),
                     **{r.lower(): counts.get(r, 0) for r in RESULTS}})
    return rows


def detail_rows(outcomes: list[Outcome]) -> list[dict]:
    rows = []
    for o in outcomes:
        exp, rec = o.expectation, o.record or {}
        rows.append({
            "id": exp["id"], "scenario": exp.get("scenario", ""), "artifact_type": exp["artifact_type"],
            "description": exp.get("description", ""), "result": o.result,
            "expected_time": _fmt_time(_parse_time(exp.get("expected_time"))),
            "parser_time": _fmt_time(o.parser_time), "difference": _fmt_delta(o.delta_seconds),
            "source": f"{rec.get('source_file', '')}: {rec.get('source_path', '')}" if rec else "",
            "note": o.note,
        })
    return rows


def render_markdown(notes: str, hives: list[dict], outcomes: list[Outcome], records: list[dict]) -> str:
    out = io.StringIO()
    total = len(outcomes)
    ok = sum(o.result in PASSING for o in outcomes)
    out.write("# Registry parser validation results\n\n")
    out.write(f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}. ")
    out.write(f"{ok} of {total} expectations passed (MATCH or ABSENT_AS_EXPECTED).\n\n")
    if notes:
        out.write(f"{notes}\n\n")
    out.write("## Hives parsed\n\n| File | Hive type | Records | Status | Warnings |\n|---|---|---|---|---|\n")
    for h in hives:
        warn = "; ".join(list(h.get("warnings") or []) + [f"{k}: {v}" for k, v in (h.get("artifact_errors") or {}).items()])
        out.write(f"| {_md_escape(h['file'])} | {h['hive_type'] or ''} | {h['records']} | {_md_escape(h['status'])} | {_md_escape(warn)} |\n")
    out.write("\n## Summary by artifact\n\n| Artifact | Records extracted | Expectations | Match | Time mismatch | No timestamp | Missing | Absent as expected | Unexpected |\n|---|---|---|---|---|---|---|---|---|\n")
    for r in summary_rows(outcomes, records):
        out.write(f"| {r['artifact_type']} | {r['records_extracted']} | {r['expected']} | {r['match']} | "
                  f"{r['time_mismatch']} | {r['no_timestamp']} | {r['missing']} | {r['absent_as_expected']} | {r['unexpected']} |\n")
    out.write("\n## Detail\n\n| ID | Scenario | Artifact | Action performed | Result | Expected time | Parser time | Difference | Source |\n|---|---|---|---|---|---|---|---|---|\n")
    for r in detail_rows(outcomes):
        result = r["result"] + (f" ({r['note']})" if r["note"] else "")
        out.write("| " + " | ".join(_md_escape(x) for x in (
            r["id"], r["scenario"], r["artifact_type"], r["description"], result,
            r["expected_time"], r["parser_time"], r["difference"], r["source"])) + " |\n")
    out.write("\nResults: MATCH = found (and time within tolerance); TIME_MISMATCH = found, time outside tolerance; "
              "NO_TIMESTAMP = found, no time to compare; MISSING = not found; ABSENT_AS_EXPECTED = not found, "
              "and the artifact is not expected to record that action; UNEXPECTED = found although it "
              "should not be.\n")
    return out.getvalue()


def render_csv(outcomes: list[Outcome]) -> str:
    rows = detail_rows(outcomes)
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


# --- CLI -----------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare Registry parser output with a log of known VM actions.")
    ap.add_argument("--hives", help="folder containing exported hives (SYSTEM, SOFTWARE, NTUSER.DAT, ...)")
    ap.add_argument("--expected", help="expectations JSON file")
    ap.add_argument("--out", help="write the report here (default: stdout)")
    ap.add_argument("--format", choices=("markdown", "csv"), default="markdown")
    ap.add_argument("--records-out", help="also save all parsed records as JSON")
    ap.add_argument("--template", metavar="PATH", help="write an example expectations file and exit")
    args = ap.parse_args(argv)

    if args.template:
        with open(args.template, "w", encoding="utf-8") as fh:
            json.dump(TEMPLATE, fh, indent=2)
        print(f"Template written to {args.template}", file=sys.stderr)
        return 0
    if not args.hives or not args.expected:
        ap.error("--hives and --expected are required (or use --template)")

    try:
        notes, expectations = load_expectations(args.expected)
        records, hives = parse_folder(args.hives)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    outcomes = evaluate(expectations, records)
    text = render_markdown(notes, hives, outcomes, records) if args.format == "markdown" else render_csv(outcomes)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print(f"Report written to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.records_out:
        with open(args.records_out, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2, ensure_ascii=False)
    return 0 if all(o.result in PASSING for o in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
