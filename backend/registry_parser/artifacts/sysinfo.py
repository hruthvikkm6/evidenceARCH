"""System information (SYSTEM and SOFTWARE) and user profiles (SOFTWARE).

SYSTEM, current control set:
  * ``Control\\ComputerName\\ComputerName``      computer name
  * ``Services\\Tcpip\\Parameters``              host name and domain
  * ``Control\\TimeZoneInformation``             configured time zone
  * ``Control\\Windows`` ``ShutdownTime``        last clean shutdown

SOFTWARE:
  * ``Microsoft\\Windows NT\\CurrentVersion``    OS edition, build, install date, owner
  * ``Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\<SID>``  user profiles
"""

from __future__ import annotations

from .. import schema
from ..hive import SOFTWARE, SYSTEM, Hive
from ..timeutil import unix_to_datetime
from .common import as_text, to_datetime, username_from_path

CONFIG_LIMITATION = (
    "Configuration value as stored when the hive was captured. It may have been "
    "changed since, and the key last-write time does not show when this specific "
    "value was set."
)
SHUTDOWN_LIMITATION = (
    "Last clean shutdown recorded by Windows. Crashes, power loss or hibernation "
    "may not update it."
)
OS_LIMITATION = (
    "InstallDate/InstallTime are reset by Windows feature updates, so they can show "
    "the last major upgrade rather than the original installation. ProductName can "
    "read 'Windows 10' on Windows 11; use CurrentBuild (22000 or later = Windows 11)."
)
PROFILE_LIMITATION = (
    "Shows that a user profile with this SID existed on the system. The folder name "
    "usually matches the account name but can differ (renamed accounts, duplicate "
    "names). Profile load time reflects the latest load only."
)


def _system(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    ccs = hive.current_control_set()
    if not ccs:
        return []
    records = []

    key = hive.key(f"{ccs}\\Control\\ComputerName\\ComputerName")
    name = as_text(key.value("ComputerName")) if key else None
    if key and name:
        records.append(ctx.make_record(
            artifact_type=schema.SYSTEM_INFO, key=key, value_name="ComputerName",
            data={"info_category": "computer_name", "computer_name": name, "control_set": ccs},
            event_timestamp=None, timestamp_type=None, limitation=CONFIG_LIMITATION,
        ))

    key = hive.key(f"{ccs}\\Services\\Tcpip\\Parameters")
    if key:
        host, domain = as_text(key.value("Hostname")), as_text(key.value("Domain"))
        if host or domain:
            records.append(ctx.make_record(
                artifact_type=schema.SYSTEM_INFO, key=key,
                data={"info_category": "network_identity", "hostname": host, "domain": domain,
                      "nv_hostname": as_text(key.value("NV Hostname")), "control_set": ccs},
                event_timestamp=None, timestamp_type=None, limitation=CONFIG_LIMITATION,
            ))

    key = hive.key(f"{ccs}\\Control\\TimeZoneInformation")
    if key:
        values = key.values()
        records.append(ctx.make_record(
            artifact_type=schema.SYSTEM_INFO, key=key,
            data={
                "info_category": "time_zone",
                "time_zone_key_name": as_text(values.get("TimeZoneKeyName")),
                "standard_name": as_text(values.get("StandardName")),
                "bias_minutes": _signed(values.get("Bias")),
                "active_time_bias_minutes": _signed(values.get("ActiveTimeBias")),
                "dynamic_daylight_disabled": values.get("DynamicDaylightTimeDisabled"),
                "control_set": ccs,
            },
            event_timestamp=None, timestamp_type=None,
            limitation=CONFIG_LIMITATION + " All timestamps from this parser are UTC; this "
                       "setting is only needed to interpret local times shown to the user.",
        ))

    key = hive.key(f"{ccs}\\Control\\Windows")
    shutdown = to_datetime(key.value("ShutdownTime")) if key else None
    if key and shutdown:
        records.append(ctx.make_record(
            artifact_type=schema.SYSTEM_INFO, key=key, value_name="ShutdownTime",
            data={"info_category": "last_shutdown", "shutdown_time_utc": shutdown, "control_set": ccs},
            event_timestamp=shutdown, timestamp_type="LAST_SHUTDOWN_UTC", limitation=SHUTDOWN_LIMITATION,
        ))
    return records


def _signed(value):
    """Bias values are stored as unsigned DWORDs but are signed minutes."""
    if isinstance(value, int) and value >= 0x80000000:
        return value - 0x100000000
    return value


def _software(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    records = []
    key = hive.key("Microsoft\\Windows NT\\CurrentVersion")
    if key:
        v = key.values()
        install_date = unix_to_datetime(v.get("InstallDate")) if isinstance(v.get("InstallDate"), int) else None
        install_time = to_datetime(v.get("InstallTime"))
        event = install_time or install_date
        records.append(ctx.make_record(
            artifact_type=schema.SYSTEM_INFO, key=key,
            data={
                "info_category": "os_installation",
                "product_name": as_text(v.get("ProductName")),
                "edition_id": as_text(v.get("EditionID")),
                "display_version": as_text(v.get("DisplayVersion")) or as_text(v.get("ReleaseId")),
                "current_build": as_text(v.get("CurrentBuild")) or as_text(v.get("CurrentBuildNumber")),
                "update_build_revision": v.get("UBR"),
                "build_lab": as_text(v.get("BuildLabEx")) or as_text(v.get("BuildLab")),
                "installation_type": as_text(v.get("InstallationType")),
                "system_root": as_text(v.get("SystemRoot")),
                "registered_owner": as_text(v.get("RegisteredOwner")),
                "registered_organization": as_text(v.get("RegisteredOrganization")),
                "product_id": as_text(v.get("ProductId")),
                "install_date_utc": install_date,
                "install_time_utc": install_time,
            },
            event_timestamp=event,
            timestamp_type="OS_INSTALL_TIME_UTC" if event else None,
            limitation=OS_LIMITATION,
        ))

    profiles = hive.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    for sid_key in profiles.subkeys() if profiles else []:
        if not sid_key.name.upper().startswith("S-1-"):
            continue
        v = sid_key.values()
        path = as_text(v.get("ProfileImagePath"))
        high, low = v.get("LocalProfileLoadTimeHigh"), v.get("LocalProfileLoadTimeLow")
        load_time = to_datetime((high << 32) | low) if isinstance(high, int) and isinstance(low, int) else None
        records.append(ctx.make_record(
            artifact_type=schema.USER_PROFILE, key=sid_key,
            data={
                "user_sid": sid_key.name,
                "profile_path": path,
                "profile_folder_name": username_from_path(path),
                "last_profile_load_utc": load_time,
                "is_well_known_service_account": sid_key.name in {"S-1-5-18", "S-1-5-19", "S-1-5-20"},
            },
            event_timestamp=load_time,
            timestamp_type="PROFILE_LAST_LOAD_UTC" if load_time else None,
            limitation=PROFILE_LIMITATION,
            user_identifier=sid_key.name,
        ))
    return records


def parse(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    if hive.hive_type == SYSTEM:
        return _system(hive, ctx)
    if hive.hive_type == SOFTWARE:
        return _software(hive, ctx)
    return []
