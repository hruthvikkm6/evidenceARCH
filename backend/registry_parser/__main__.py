"""Command line: parse a hive and write common-schema JSON.

    python -m registry_parser SYSTEM --case-id demo-case --out system_records.json
"""

import argparse
import json
import os
import sys
import uuid

from . import RegistryParser, RegistryParserError


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="registry_parser", description=__doc__.splitlines()[0])
    ap.add_argument("hive", help="path to a hive file (SYSTEM, SOFTWARE, NTUSER.DAT)")
    ap.add_argument("--case-id", default="local-case")
    ap.add_argument("--file-id", default=None, help="uploaded file ID (default: random UUID)")
    ap.add_argument("--out", help="write records JSON here (default: stdout)")
    ap.add_argument("--report", action="store_true", help="include the parse report")
    args = ap.parse_args(argv)

    parser = RegistryParser()
    try:
        records, report = parser.parse_with_report(
            case_id=args.case_id, file_id=args.file_id or str(uuid.uuid4()),
            source_file=os.path.basename(args.hive), working_copy_path=args.hive)
    except RegistryParserError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    payload = {"report": report.as_dict(), "records": records} if args.report else records
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"{len(records)} records written to {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
