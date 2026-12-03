"""Artifact parsers. Each module exposes ``parse(hive, ctx) -> list[dict]``
and returns an empty list for hive types it does not handle."""

from . import autoruns, bam, recentdocs, sysinfo, usb, userassist

ALL_PARSERS = {
    "system_info": sysinfo,
    "usb": usb,
    "bam_dam": bam,
    "userassist": userassist,
    "autoruns": autoruns,
    "recentdocs": recentdocs,
}
