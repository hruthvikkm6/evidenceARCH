"""Synthetic SYSTEM, SOFTWARE and NTUSER.DAT hives with known contents.

The values here are the "ground truth" that the tests compare parser output
against. They are invented for testing; no data comes from a real computer.

Scenario: on LAB-PC01, user ``alice`` (SID ...-1001) connects a SanDisk USB
stick, runs Notepad and a setup program from Explorer, opens two documents,
and a program named ``updater`` is added to the Run key.
"""

from __future__ import annotations

import codecs
import struct
from datetime import datetime, timezone

from .hive_builder import (Key, binary, build_hive, devprop_time, dword, filetime,
                           multi_sz, qword, sz)

UTC = timezone.utc
ALICE_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

USB_SERIAL = "4C530001231108116054"
USB_FIRST_INSTALL = datetime(2026, 3, 4, 10, 15, 0, tzinfo=UTC)
USB_LAST_ARRIVAL = datetime(2026, 3, 6, 9, 0, 0, tzinfo=UTC)
USB_LAST_REMOVAL = datetime(2026, 3, 6, 9, 45, 0, tzinfo=UTC)
GENERATED_SERIAL_INSTANCE = "7&2A3B4C5D&0"
BAM_NOTEPAD_TIME = datetime(2026, 3, 6, 9, 20, 0, tzinfo=UTC)
SHUTDOWN_TIME = datetime(2026, 3, 6, 18, 0, 0, tzinfo=UTC)
INSTALL_TIME = datetime(2025, 11, 20, 8, 30, 0, tzinfo=UTC)
PROFILE_LOAD_TIME = datetime(2026, 3, 6, 8, 55, 0, tzinfo=UTC)
USERASSIST_NOTEPAD_TIME = datetime(2026, 3, 6, 9, 20, 5, tzinfo=UTC)
USERASSIST_SETUP_TIME = datetime(2026, 3, 6, 9, 30, 0, tzinfo=UTC)
RECENTDOCS_ROOT_WRITE = datetime(2026, 3, 6, 9, 35, 0, tzinfo=UTC)
RUN_KEY_WRITE = datetime(2026, 3, 6, 9, 31, 0, tzinfo=UTC)

CCS = "ControlSet001"
DEVPROP = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"


def system_hive() -> bytes:
    root = Key("ROOT")
    root.add("Select", [dword("Current", 1), dword("LastKnownGood", 1)])
    root.add(f"{CCS}\\Control\\ComputerName\\ComputerName", [sz("ComputerName", "LAB-PC01")])
    root.add(f"{CCS}\\Services\\Tcpip\\Parameters", [sz("Hostname", "LAB-PC01"), sz("Domain", "lab.local")])
    root.add(f"{CCS}\\Control\\TimeZoneInformation", [
        sz("TimeZoneKeyName", "India Standard Time"), sz("StandardName", "@tzres.dll,-2742"),
        dword("Bias", -330), dword("ActiveTimeBias", -330)])
    root.add(f"{CCS}\\Control\\Windows", [binary("ShutdownTime", struct.pack("<Q", filetime(SHUTDOWN_TIME)))])

    # USB mass storage with a real serial, plus its USB parent entry.
    stor = root.add(
        f"{CCS}\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\{USB_SERIAL}&0",
        [sz("FriendlyName", "SanDisk Cruzer Blade USB Device"), sz("Service", "disk"),
         sz("ContainerID", "{11111111-2222-3333-4444-555555555555}"),
         multi_sz("HardwareID", ["USBSTOR\\DiskSanDisk_Cruzer_Blade___1.00", "GenDisk"])],
        last_write=USB_LAST_ARRIVAL)
    stor.add(f"{DEVPROP}\\0064", [devprop_time(USB_FIRST_INSTALL)])
    stor.add(f"{DEVPROP}\\0066", [devprop_time(USB_LAST_ARRIVAL)])
    stor.add(f"{DEVPROP}\\0067", [devprop_time(USB_LAST_REMOVAL)])
    root.add(f"{CCS}\\Enum\\USB\\VID_0781&PID_5567\\{USB_SERIAL}",
             [sz("Service", "USBSTOR"), sz("DeviceDesc", "USB Mass Storage Device")])

    # Device without a unique serial and without property timestamps.
    root.add(f"{CCS}\\Enum\\USBSTOR\\Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07\\{GENERATED_SERIAL_INSTANCE}",
             [sz("FriendlyName", "Generic Flash Disk USB Device")],
             last_write=datetime(2026, 2, 1, 12, 0, tzinfo=UTC))

    root.add(f"{CCS}\\Services\\bam\\State\\UserSettings\\{ALICE_SID}", [
        binary("\\Device\\HarddiskVolume3\\Windows\\System32\\notepad.exe",
               struct.pack("<Q", filetime(BAM_NOTEPAD_TIME)) + b"\x00" * 16),
        dword("Version", 1), dword("SequenceNumber", 7)])
    return build_hive(root, "SYSTEM")


def software_hive() -> bytes:
    root = Key("ROOT")
    root.add("Classes")
    root.add("Microsoft\\Windows NT\\CurrentVersion", [
        sz("ProductName", "Windows 10 Pro"), sz("EditionID", "Professional"),
        sz("DisplayVersion", "23H2"), sz("CurrentBuild", "22631"), dword("UBR", 3007),
        sz("RegisteredOwner", "alice"), sz("SystemRoot", "C:\\Windows"),
        dword("InstallDate", int(INSTALL_TIME.timestamp())), qword("InstallTime", filetime(INSTALL_TIME))])
    root.add(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{ALICE_SID}", [
        sz("ProfileImagePath", "C:\\Users\\alice", type_=2),
        dword("LocalProfileLoadTimeHigh", filetime(PROFILE_LOAD_TIME) >> 32),
        dword("LocalProfileLoadTimeLow", filetime(PROFILE_LOAD_TIME) & 0xFFFFFFFF)])
    root.add("Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18",
             [sz("ProfileImagePath", "%systemroot%\\system32\\config\\systemprofile", type_=2)])
    root.add("Microsoft\\Windows\\CurrentVersion\\Run", [
        sz("SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe", type_=2)],
        last_write=RUN_KEY_WRITE)
    root.add("Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
             [binary("SecurityHealth", b"\x06" + b"\x00" * 11)])
    return build_hive(root, "\\SystemRoot\\System32\\Config\\SOFTWARE")


def _userassist_data(count: int, focus_count: int, focus_ms: int, last_run: datetime) -> bytes:
    data = bytearray(72)
    struct.pack_into("<IIII", data, 0, 0, count, focus_count, focus_ms)
    struct.pack_into("<Q", data, 60, filetime(last_run))
    return bytes(data)


def _recentdoc(name: str) -> bytes:
    # UTF-16 name, terminator, then a stand-in for the trailing shell item.
    return (name + "\x00").encode("utf-16-le") + b"\x14\x00" + b"\x32\x00" * 9 + b"\x00\x00"


def _mru(*indexes: int) -> bytes:
    return struct.pack(f"<{len(indexes) + 1}I", *indexes, 0xFFFFFFFF)


def ntuser_hive() -> bytes:
    root = Key("ROOT")
    root.add("Control Panel")
    root.add("Environment")
    cv = "Software\\Microsoft\\Windows\\CurrentVersion"
    root.add(f"{cv}\\Explorer\\Shell Folders", [sz("Desktop", "C:\\Users\\alice\\Desktop")])
    ua = f"{cv}\\Explorer\\UserAssist"
    rot = lambda s: codecs.encode(s, "rot_13")  # noqa: E731
    root.add(f"{ua}\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count", [
        binary(rot("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe"),
               _userassist_data(3, 5, 42000, USERASSIST_NOTEPAD_TIME)),
        binary(rot("C:\\Users\\alice\\Downloads\\setup.exe"),
               _userassist_data(1, 1, 1500, USERASSIST_SETUP_TIME)),
        binary(rot("UEME_CTLSESSION"), b"\x00" * 1612)])
    root.add(f"{cv}\\Run", [sz("updater", '"C:\\Users\\alice\\AppData\\Roaming\\upd\\updater.exe" /silent')],
             last_write=RUN_KEY_WRITE)
    root.add(f"{cv}\\Explorer\\StartupApproved\\Run", [binary("updater", b"\x03" + b"\x00" * 11)])
    rd = f"{cv}\\Explorer\\RecentDocs"
    root.add(rd, [binary("0", _recentdoc("report.docx")), binary("1", _recentdoc("budget.xlsx")),
                  binary("MRUListEx", _mru(1, 0))], last_write=RECENTDOCS_ROOT_WRITE)
    root.add(f"{rd}\\.docx", [binary("0", _recentdoc("report.docx")), binary("MRUListEx", _mru(0))],
             last_write=datetime(2026, 3, 6, 9, 33, tzinfo=UTC))
    return build_hive(root, "\\??\\C:\\Users\\alice\\ntuser.dat")


ALL = {"SYSTEM": system_hive, "SOFTWARE": software_hive, "NTUSER.DAT": ntuser_hive}
