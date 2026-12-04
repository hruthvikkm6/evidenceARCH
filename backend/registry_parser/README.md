# Registry parser (Member 2)

Parses Windows Registry hives (SYSTEM, SOFTWARE, NTUSER.DAT) and returns
artifacts in the EvidenceARCH common evidence schema. Low-level hive reading
uses [regipy](https://github.com/mkorman90/regipy); the artifact logic,
schema mapping and validation are in this module.

```
registry_parser/
├── parser.py        RegistryParser: the backend adapter (parse / parse_with_report)
├── hive.py          hive validation, hive-type detection, damage-tolerant key access
├── schema.py        common-schema record builder, artifact types, status values
├── errors.py        typed errors for missing / invalid / corrupt / unsupported files
├── timeutil.py      FILETIME and Unix time conversion (always UTC)
├── artifacts/       one parser per artifact (usb, bam, userassist, autoruns, recentdocs, sysinfo)
├── validate_vm.py   compares parser output with a log of known VM actions (Section 2D)
├── sample_data/     synthetic hives, expected JSON output, example expectations file
└── tests/           unit tests and the synthetic hive writer
```

## Usage

```python
from registry_parser import RegistryParser

parser = RegistryParser()
records = parser.parse(case_id=case_id, file_id=upload_id,
                       source_file="SYSTEM", working_copy_path="/path/to/working/copy")
```

From the command line (run in `backend/`):

```bash
pip install -r registry_parser/requirements.txt
python -m registry_parser path/to/SYSTEM --case-id my-case --out records.json --report
```

Tests: `python -m pytest registry_parser -q`

## Backend integration

Wired in by Member 1 (upstream commit `bc6202c`, "feat: integrate registry parser"):

- `app/api/routes.py` uses `RegistryParser()` for uploaded files and keeps
  `DemoParser()` for synthetic demo fixtures (`is_demo`), so the demo button still works.
- `RegistryParserError` (missing / invalid / corrupt / unsupported hive) returns
  **HTTP 422**; any other exception still returns 503.
- `regipy` is in `backend/requirements.txt`.
- Upload accepts `.dat`, `.hive`, `.bin`, and extensionless files named exactly
  `SYSTEM`, `SOFTWARE`, `SAM` or `SECURITY` (case-insensitive) if they start with `regf`.
- `.reg` exports are stored but not parsed (HTTP 415 on parse; the demo `.reg` still uses the demo parser).

Open points for Member 1:

1. **422 message is generic.** The route replaces the parser's message with a fixed
   text, so the investigator cannot tell "not a hive" from "truncated" or "SAM not
   supported". Returning `type(exc).__name__` plus the message would help
   (`HiveNotFoundError` includes the server-side working-copy path, so map that one to a fixed text).
2. **Hive file names.** An NTUSER hive saved as `NTUSER` (no extension) is rejected at
   upload; it must keep `.DAT`. `UsrClass.dat` uploads but returns 422 (not a Phase 1
   hive). Transaction logs (`.LOG1/.LOG2`) are not uploadable or applied (see limitations).
3. **Parse report.** `RegistryParser.last_report` (hive type, dirty flag, warnings,
   per-artifact errors) is not stored or shown. Storing it with the evidence file
   would make warnings visible without opening each record.

`RegistryParser` implements `RegistryParserAdapter` from
`app/integrations/adapters.py`; its records validate against `EvidenceRecordIn`.

## Input handling

| Input | Result |
|---|---|
| Path missing, empty or a directory | `HiveNotFoundError` |
| Empty file, no `regf` signature (text, `.reg` export, random data) | `InvalidHiveError` |
| `regf` header but truncated, no `hbin`, unreadable root key | `CorruptHiveError` |
| Valid hive of a type not handled (SAM, SECURITY, unknown) | `UnsupportedHiveError` |
| Base-block checksum mismatch | parsed, every record `PARSED_WITH_WARNINGS` |
| Dirty hive (sequence numbers differ, logs not applied) | parsed, every record `PARSED_WITH_WARNINGS` |
| One damaged key or value inside a readable hive | that key skipped, the rest parsed, records `PARSED_WITH_WARNINGS` |
| One artifact parser crashes | other artifacts still returned; error in `ParseReport.artifact_errors` |

Hive type is detected from the key structure (e.g. SYSTEM has `Select` and
`ControlSet00N`), so a hive uploaded under any file name is recognised. The
file name is only a fallback. The parser never writes to the file.

## Record format

Every record has exactly the `EvidenceRecordIn` fields. Conventions:

| Field | Value |
|---|---|
| `source_file` | uploaded file name, as given by the backend |
| `source_path` | key path from the hive root, plus `\<value name>` when the record is one value |
| `event_timestamp` | ISO-8601 UTC, **only** when the time belongs to this specific record; otherwise `null` |
| `timestamp_type` | what the time means (table below); `null` when there is no timestamp |
| `user_identifier` | SID (BAM, ProfileList) or profile folder name (NTUSER artifacts) |
| `device_identifier` | USB serial (upper case), or full instance path if Windows generated the serial |
| `file_hash` | always `null`: the Registry does not store file hashes |
| `parser_version` | `member2-registry/0.1.0` |
| `validation_status` | `PARSED` or `PARSED_WITH_WARNINGS`. `VALIDATED` is reserved for results confirmed in a controlled scenario |

`extracted_data` always contains these provenance keys, plus artifact fields:

`hive_type`, `registry_key`, `registry_live_path` (e.g. `HKLM\SYSTEM\...`),
`registry_value`, `key_last_write_utc`, `forensic_limitation`, and
`parser_warnings` when there are any.

To link an NTUSER folder name to a SID, use the `USER_PROFILE` records from
SOFTWARE (`profile_folder_name` ↔ `user_sid`).

## Artifact reference and limitations

| `artifact_type` | Hive and key | Key fields | `timestamp_type` |
|---|---|---|---|
| `USB_STORAGE_DEVICE` | SYSTEM `<CCS>\Enum\USBSTOR\<class>\<instance>` | vendor, product, revision, serial_number, friendly_name, container_id, first_install / last_arrival / last_removal | `USB_FIRST_INSTALL_UTC`, else `USB_INSTANCE_KEY_LAST_WRITE_UTC` |
| `USB_DEVICE` | SYSTEM `<CCS>\Enum\USB\VID_xxxx&PID_xxxx\<instance>` | vendor_id, product_id, serial_number, service | same as above |
| `BAM_ENTRY` / `DAM_ENTRY` | SYSTEM `<CCS>\Services\bam\State\UserSettings\<SID>` (and older `bam\UserSettings`) | program_path, user_sid | `BAM_LAST_EXECUTION_UTC` |
| `USERASSIST_ENTRY` | NTUSER `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` | program (ROT13-decoded), program_resolved, run_count, focus_count, focus_time_ms | `USERASSIST_LAST_RUN_UTC` |
| `AUTORUN_ENTRY` | SOFTWARE / NTUSER `...\CurrentVersion\Run`, `RunOnce`, `Wow6432Node`, `Policies\Explorer\Run` | entry_name, command, executable_path, scope, startup_approved_state | none (see limitation) |
| `RECENT_DOC` | NTUSER `...\Explorer\RecentDocs` and extension subkeys | file_name, extension_list, mru_position | `RECENTDOCS_MOST_RECENT_ENTRY_KEY_LAST_WRITE_UTC` for position 0 only |
| `SYSTEM_INFO` | SYSTEM ComputerName, Tcpip\Parameters, TimeZoneInformation, Control\Windows; SOFTWARE `Windows NT\CurrentVersion` | info_category + values | `LAST_SHUTDOWN_UTC`, `OS_INSTALL_TIME_UTC` |
| `USER_PROFILE` | SOFTWARE `Windows NT\CurrentVersion\ProfileList\<SID>` | user_sid, profile_path, profile_folder_name | `PROFILE_LAST_LOAD_UTC` |

`<CCS>` is the control set named by `Select\Current`; other control sets are
not parsed in Phase 1.

What each artifact does **not** prove (also stored in every record as
`forensic_limitation`):

- **USB.** A USBSTOR entry shows that a device was registered (its driver was
  installed). It does not show that files were copied to or from it, who
  connected it, or how often. Arrival and removal times are only the latest
  ones. Serials with `&` as the second character are generated by Windows and
  are not unique to the device.
- **BAM/DAM.** Last execution per SID only (Windows 10 1709 and later). Older
  entries are purged at boot (about 7 days). Paths use `\Device\HarddiskVolumeN`,
  not drive letters. It does not show run count or duration.
- **UserAssist.** Only GUI launches through Explorer. Command-line, service and
  scheduled-task executions are usually missing. Only the latest run time is
  kept, and counts can be reset.
- **Run / RunOnce.** Shows configuration at capture time, not that the program
  ran. The key last-write time changes when any value changes, so it cannot date
  one entry; `event_timestamp` is therefore `null`.
- **RecentDocs.** Stores only the name, not the full path or drive. Only the
  most recent item in each list can be dated, approximately.
- **System info.** InstallDate is reset by feature updates. ProductName can read
  "Windows 10" on Windows 11 (check `current_build` ≥ 22000). ShutdownTime is
  only updated on clean shutdowns.
- **Transaction logs.** `.LOG1` / `.LOG2` files are not applied. If the hive is
  dirty, recent changes may be missing; records are flagged.

## Forensic validation (allocation Section 2D)

The unit tests check the parser against synthetic hives whose contents are
known (`tests/fixtures.py`). That proves the decoding logic, not that real
Windows writes the data the way the tests assume. Validation against real
hives from controlled Windows VM scenarios uses `validate_vm.py`:

1. Snapshot a clean Windows 10/11 VM. Note the build (`winver`).
2. Get a starting expectations file and edit it as you go:
   `python -I backend/registry_parser/validate_vm.py --template expected.json`
3. Perform each scenario action and write its UTC time into `expected.json`, e.g.
   - Scenario 1: plug in a known USB stick (record its serial from Device Manager), open a file on it, remove it.
   - Scenario 2: run three programs from the Start menu and one from `cmd.exe`
     (mark that one `"expect_absent": true` for UserAssist); add a Run value.
   - Scenario 3: open documents of three types from Explorer; change the time zone.
4. Shut down cleanly (so the hives are flushed), mount the VM disk read-only and copy
   `Windows\System32\config\SYSTEM`, `SOFTWARE` and `Users\<user>\NTUSER.DAT`
   (plus their `.LOG1/.LOG2`, kept for the record) into one folder.
5. Run the comparison and paste the Markdown tables into the report:

   ```bash
   python -I backend/registry_parser/validate_vm.py --hives vm_hives/ --expected expected.json \
       --out validation_results.md --records-out vm_records.json
   ```

   `--format csv` gives a spreadsheet instead. Exit code 0 means every expectation passed.

6. For each `MISSING`, `TIME_MISMATCH` or `UNEXPECTED` row, decide whether it is a parser
   bug (fix it, add a unit test) or an artifact limitation (document it above).
   Only after this mark the confirmed record types as `VALIDATED`.

`sample_data/expected_synthetic.json` is a filled-in example against the synthetic hives:

```bash
python -I backend/registry_parser/validate_vm.py --hives backend/registry_parser/sample_data \
    --expected backend/registry_parser/sample_data/expected_synthetic.json
```

Result codes: `MATCH` (found, time within tolerance), `TIME_MISMATCH`, `NO_TIMESTAMP`
(found, but the artifact gives no time, e.g. Run entries), `MISSING`,
`ABSENT_AS_EXPECTED` and `UNEXPECTED` (for `"expect_absent": true` rows).
