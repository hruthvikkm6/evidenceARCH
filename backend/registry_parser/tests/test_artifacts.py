"""Each artifact parser compared with the known contents of the synthetic hives."""

from registry_parser.tests import fixtures as fx


def _of(records, artifact_type):
    return [r for r in records if r["artifact_type"] == artifact_type]


def _iso(dt):
    return dt.isoformat()


# --- USB --------------------------------------------------------------------

def test_usbstor_device_with_serial(parsed):
    records, _ = parsed["SYSTEM"]
    devices = {r["device_identifier"]: r for r in _of(records, "USB_STORAGE_DEVICE")}
    sandisk = devices[fx.USB_SERIAL]
    data = sandisk["extracted_data"]
    assert data["vendor"] == "SanDisk"
    assert data["product"] == "Cruzer Blade"
    assert data["revision"] == "1.00"
    assert data["serial_number"] == fx.USB_SERIAL
    assert data["serial_is_windows_generated"] is False
    assert data["friendly_name"] == "SanDisk Cruzer Blade USB Device"
    assert data["first_install_utc"] == _iso(fx.USB_FIRST_INSTALL)
    assert data["last_arrival_utc"] == _iso(fx.USB_LAST_ARRIVAL)
    assert data["last_removal_utc"] == _iso(fx.USB_LAST_REMOVAL)
    assert sandisk["event_timestamp"] == _iso(fx.USB_FIRST_INSTALL)
    assert sandisk["timestamp_type"] == "USB_FIRST_INSTALL_UTC"
    assert sandisk["source_path"].startswith("ControlSet001\\Enum\\USBSTOR\\Disk&Ven_SanDisk")


def test_usbstor_generated_serial_not_used_as_device_id(parsed):
    records, _ = parsed["SYSTEM"]
    generic = [r for r in _of(records, "USB_STORAGE_DEVICE") if r["extracted_data"]["vendor"] == "Generic"][0]
    assert generic["extracted_data"]["serial_is_windows_generated"] is True
    assert generic["extracted_data"]["serial_number"] is None
    assert generic["device_identifier"].startswith("USBSTOR\\")
    # No property timestamps: falls back to the instance key's last-write time, labelled as such.
    assert generic["timestamp_type"] == "USB_INSTANCE_KEY_LAST_WRITE_UTC"


def test_usb_parent_device_shares_identifier_with_usbstor(parsed):
    records, _ = parsed["SYSTEM"]
    usb = _of(records, "USB_DEVICE")
    assert len(usb) == 1
    assert usb[0]["extracted_data"]["vendor_id"] == "0781"
    assert usb[0]["extracted_data"]["product_id"] == "5567"
    assert usb[0]["device_identifier"] == fx.USB_SERIAL


def test_usb_records_state_forensic_limitation(parsed):
    records, _ = parsed["SYSTEM"]
    for record in _of(records, "USB_STORAGE_DEVICE"):
        note = record["extracted_data"]["forensic_limitation"]
        assert "does not show that files were copied" in note


# --- BAM ----------------------------------------------------------------------

def test_bam_entry(parsed):
    records, _ = parsed["SYSTEM"]
    bam = _of(records, "BAM_ENTRY")
    assert len(bam) == 1  # Version and SequenceNumber are skipped
    entry = bam[0]
    assert entry["extracted_data"]["program_path"].endswith("\\notepad.exe")
    assert entry["user_identifier"] == fx.ALICE_SID
    assert entry["event_timestamp"] == _iso(fx.BAM_NOTEPAD_TIME)
    assert entry["timestamp_type"] == "BAM_LAST_EXECUTION_UTC"


# --- System info --------------------------------------------------------------

def test_system_info_from_system_hive(parsed):
    records, _ = parsed["SYSTEM"]
    info = {r["extracted_data"]["info_category"]: r for r in _of(records, "SYSTEM_INFO")}
    assert info["computer_name"]["extracted_data"]["computer_name"] == "LAB-PC01"
    assert info["network_identity"]["extracted_data"]["domain"] == "lab.local"
    assert info["time_zone"]["extracted_data"]["time_zone_key_name"] == "India Standard Time"
    assert info["time_zone"]["extracted_data"]["bias_minutes"] == -330
    assert info["last_shutdown"]["event_timestamp"] == _iso(fx.SHUTDOWN_TIME)


def test_os_installation_from_software_hive(parsed):
    records, _ = parsed["SOFTWARE"]
    os_info = [r for r in _of(records, "SYSTEM_INFO") if r["extracted_data"]["info_category"] == "os_installation"][0]
    data = os_info["extracted_data"]
    assert data["product_name"] == "Windows 10 Pro"
    assert data["current_build"] == "22631"
    assert data["display_version"] == "23H2"
    assert data["install_date_utc"] == _iso(fx.INSTALL_TIME)
    assert os_info["event_timestamp"] == _iso(fx.INSTALL_TIME)
    assert "Windows 11" in data["forensic_limitation"]


def test_user_profiles(parsed):
    records, _ = parsed["SOFTWARE"]
    profiles = {r["user_identifier"]: r for r in _of(records, "USER_PROFILE")}
    alice = profiles[fx.ALICE_SID]
    assert alice["extracted_data"]["profile_folder_name"] == "alice"
    assert alice["event_timestamp"] == _iso(fx.PROFILE_LOAD_TIME)
    assert profiles["S-1-5-18"]["extracted_data"]["is_well_known_service_account"] is True


# --- Run / RunOnce --------------------------------------------------------------

def test_machine_run_entry(parsed):
    records, _ = parsed["SOFTWARE"]
    runs = _of(records, "AUTORUN_ENTRY")
    assert len(runs) == 1
    data = runs[0]["extracted_data"]
    assert data["entry_name"] == "SecurityHealth"
    assert data["scope"] == "all_users"
    assert data["startup_approved_state"] == "enabled"
    assert runs[0]["event_timestamp"] is None  # key last-write cannot date one entry
    assert data["key_last_write_utc"] == _iso(fx.RUN_KEY_WRITE)


def test_user_run_entry(parsed):
    records, _ = parsed["NTUSER.DAT"]
    run = _of(records, "AUTORUN_ENTRY")[0]
    assert run["extracted_data"]["executable_path"] == "C:\\Users\\alice\\AppData\\Roaming\\upd\\updater.exe"
    assert run["extracted_data"]["startup_approved_state"] == "disabled"
    assert run["user_identifier"] == "alice"
    assert "does not prove the program ever ran" in run["extracted_data"]["forensic_limitation"]


# --- UserAssist ---------------------------------------------------------------

def test_userassist_entries(parsed):
    records, _ = parsed["NTUSER.DAT"]
    entries = {r["extracted_data"]["program_resolved"]: r for r in _of(records, "USERASSIST_ENTRY")}
    assert len(entries) == 2  # UEME_CTLSESSION is skipped
    notepad = entries["%SystemRoot%\\System32\\notepad.exe"]
    assert notepad["extracted_data"]["run_count"] == 3
    assert notepad["extracted_data"]["focus_time_ms"] == 42000
    assert notepad["event_timestamp"] == _iso(fx.USERASSIST_NOTEPAD_TIME)
    assert notepad["user_identifier"] == "alice"
    setup = entries["C:\\Users\\alice\\Downloads\\setup.exe"]
    assert setup["event_timestamp"] == _iso(fx.USERASSIST_SETUP_TIME)
    assert setup["extracted_data"]["userassist_category"] == "executable_launch"


# --- RecentDocs ---------------------------------------------------------------

def test_recentdocs_only_most_recent_is_dated(parsed):
    records, _ = parsed["NTUSER.DAT"]
    docs = _of(records, "RECENT_DOC")
    root = {r["extracted_data"]["file_name"]: r for r in docs if r["extracted_data"]["extension_list"] is None}
    assert set(root) == {"report.docx", "budget.xlsx"}
    # MRUListEx = [1, 0]: value 1 (budget.xlsx) is most recent.
    assert root["budget.xlsx"]["extracted_data"]["mru_position"] == 0
    assert root["budget.xlsx"]["event_timestamp"] == _iso(fx.RECENTDOCS_ROOT_WRITE)
    assert root["report.docx"]["extracted_data"]["mru_position"] == 1
    assert root["report.docx"]["event_timestamp"] is None
    assert root["report.docx"]["timestamp_type"] is None


def test_recentdocs_extension_subkey(parsed):
    records, _ = parsed["NTUSER.DAT"]
    ext = [r for r in _of(records, "RECENT_DOC") if r["extracted_data"]["extension_list"] == ".docx"]
    assert len(ext) == 1 and ext[0]["extracted_data"]["file_name"] == "report.docx"


# --- Cross-hive -----------------------------------------------------------------

def test_hives_only_produce_their_own_artifacts(parsed):
    expected = {
        "SYSTEM": {"USB_STORAGE_DEVICE", "USB_DEVICE", "BAM_ENTRY", "SYSTEM_INFO"},
        "SOFTWARE": {"SYSTEM_INFO", "USER_PROFILE", "AUTORUN_ENTRY"},
        "NTUSER.DAT": {"USERASSIST_ENTRY", "AUTORUN_ENTRY", "RECENT_DOC"},
    }
    for name, (records, report) in parsed.items():
        assert {r["artifact_type"] for r in records} == expected[name], name
        assert report.artifact_errors == {}
        assert report.warnings == []
