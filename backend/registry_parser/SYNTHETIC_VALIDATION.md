# Synthetic-hive validation results

> These results come from the synthetic sample hives in `sample_data/`, whose contents are known in advance. They show that the parser decodes each artifact correctly. They are **not** a substitute for validation against hives from a real Windows VM (allocation Section 2D), which is still to be done.

Command: `python -I backend/registry_parser/validate_vm.py --hives backend/registry_parser/sample_data --expected backend/registry_parser/sample_data/expected_synthetic.json`

Generated 2026-12-04 11:37 UTC. 8 of 8 expectations passed (MATCH or ABSENT_AS_EXPECTED).

Synthetic sample hives (sample_data/). Ground truth is defined in tests/fixtures.py; no VM was used.

## Hives parsed

| File | Hive type | Records | Status | Warnings |
|---|---|---|---|---|
| NTUSER.DAT | NTUSER | 6 | ok |  |
| SOFTWARE | SOFTWARE | 4 | ok |  |
| SYSTEM | SYSTEM | 8 | ok |  |

## Summary by artifact

| Artifact | Records extracted | Expectations | Match | Time mismatch | No timestamp | Missing | Absent as expected | Unexpected |
|---|---|---|---|---|---|---|---|---|
| AUTORUN_ENTRY | 2 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| BAM_ENTRY | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| RECENT_DOC | 3 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| SYSTEM_INFO | 5 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| USB_DEVICE | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| USB_STORAGE_DEVICE | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| USERASSIST_ENTRY | 2 | 2 | 1 | 0 | 0 | 0 | 1 | 0 |
| USER_PROFILE | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Detail

| ID | Scenario | Artifact | Action performed | Result | Expected time | Parser time | Difference | Source |
|---|---|---|---|---|---|---|---|---|
| SYN-USB-1 | USB | USB_STORAGE_DEVICE | SanDisk Cruzer Blade first installed | MATCH | 2026-03-04 10:15:00 UTC | 2026-03-04 10:15:00 UTC | +0m00s | SYSTEM: ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231108116054&0 |
| SYN-USB-2 | USB | USB_STORAGE_DEVICE | SanDisk removed | MATCH | 2026-03-06 09:45:00 UTC | 2026-03-06 09:45:00 UTC | +0m00s | SYSTEM: ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231108116054&0 |
| SYN-EXEC-1 | Execution | USERASSIST_ENTRY | Notepad run from Start menu | MATCH | 2026-03-06 09:20:00 UTC | 2026-03-06 09:20:05 UTC | +0m05s | NTUSER.DAT: Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count\{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\abgrcnq.rkr |
| SYN-EXEC-2 | Execution | BAM_ENTRY | Notepad in BAM | MATCH | 2026-03-06 09:20:00 UTC | 2026-03-06 09:20:00 UTC | +0m00s | SYSTEM: ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1111111111-2222222222-3333333333-1001\\Device\HarddiskVolume3\Windows\System32\notepad.exe |
| SYN-EXEC-3 | Execution | USERASSIST_ENTRY | calc.exe from cmd.exe (not in UserAssist) | ABSENT_AS_EXPECTED |  |  |  |  |
| SYN-PERSIST-1 | Persistence | AUTORUN_ENTRY | updater added to user Run key | MATCH |  |  |  | NTUSER.DAT: Software\Microsoft\Windows\CurrentVersion\Run\updater |
| SYN-DOC-1 | Documents | RECENT_DOC | budget.xlsx opened last | MATCH | 2026-03-06 09:35:00 UTC | 2026-03-06 09:35:00 UTC | +0m00s | NTUSER.DAT: Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\1 |
| SYN-SYS-1 | System | SYSTEM_INFO | Computer name LAB-PC01 | MATCH |  |  |  | SYSTEM: ControlSet001\Control\ComputerName\ComputerName\ComputerName |

Results: MATCH = found (and time within tolerance); TIME_MISMATCH = found, time outside tolerance; NO_TIMESTAMP = found, no time to compare; MISSING = not found; ABSENT_AS_EXPECTED = not found, and the artifact is not expected to record that action; UNEXPECTED = found although it should not be.
