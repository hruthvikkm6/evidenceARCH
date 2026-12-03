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
├── sample_data/     synthetic hives + expected JSON output for other members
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

## Backend integration (not yet wired)

`RegistryParser` implements `RegistryParserAdapter` from
`app/integrations/adapters.py`. To switch the backend from the demo parser,
Member 1's `app/api/routes.py` needs:

```python
from registry_parser import RegistryParser
parser = RegistryParser()   # replaces DemoParser()
```

and `regipy` added to `backend/requirements.txt`. The route catches every
exception as HTTP 503 today; mapping `RegistryParserError` subclasses to
422 (invalid/corrupt/unsupported) would give the investigator a clearer message.

`.reg` text exports (`REGISTRY_EXPORT`) are rejected with `InvalidHiveError`;
only binary hives are parsed in Phase 1.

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
hives from controlled Windows VM scenarios is still to be done:

1. Snapshot a clean Windows 10/11 VM.
2. Perform and log each scenario action with its wall-clock time (UTC), e.g.
   - Scenario 1: plug in a known USB stick (record serial), open a file from it, remove it.
   - Scenario 2: run three programs from the Start menu, one from `cmd.exe`; add a Run key entry.
   - Scenario 3: open documents of three types from Explorer; change the time zone.
3. Shut down cleanly; copy SYSTEM, SOFTWARE and the user's NTUSER.DAT (with
   `.LOG1/.LOG2`) from the VM disk.
4. Run `python -m registry_parser <hive> --report` and compare each record with
   the action log: present / missing / wrong value / wrong time.
5. Record results and any parser fixes in a validation table; only then mark
   confirmed record types as `VALIDATED`.
