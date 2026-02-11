#!/usr/bin/env python3
"""
stub_files.py
=============
Firefox profile stub files generator.
Creates realistic Firefox profile files for CTF challenges.
"""

import json
import secrets
import sqlite3
from pathlib import Path


def write_stub_files(profile_dir, now_ms):
    """
    Write all realistic Firefox profile stub files.
    
    Args:
        profile_dir: Path to Firefox profile directory
        now_ms: Current timestamp in milliseconds
    """
    d = Path(profile_dir)
    now_s = now_ms // 1000
    stub_lz4 = b"mozLz40\x00" + b"\x00" * 8
    
    _write_text_configs(d, now_ms, now_s)
    _write_binary_files(d, stub_lz4)
    _write_sqlite_databases(d)
    _write_security_deltas(d)


# ═══════════════════════════════════════════════════════════════════════════
# TEXT CONFIGURATION FILES
# ═══════════════════════════════════════════════════════════════════════════

def _write_text_configs(d, now_ms, now_s):
    """Write text configuration files."""
    
    # Compatibility and version info
    (d / "compatibility.ini").write_text(
        "[Compatibility]\n"
        "LastVersion=133.0.2_20250203190836/133.0.2\n"
        "LastOSABI=WINNT_x86_64-msvc\n"
        "LastPlatformDir=C:\\Program Files\\Mozilla Firefox\\browser\n"
        "LastAppDir=C:\\Program Files\\Mozilla Firefox\\browser\n"
    )
    
    # Simple JSON configs (compact)
    (d / "times.json").write_text(json.dumps({"created": now_ms - 86400000 * 30, "firstUse": now_ms - 86400000 * 28}))
    (d / "xulstore.json").write_text("{}")
    (d / "sessionCheckpoints.json").write_text(json.dumps({
        "profile-after-change": True, "final-ui-startup": True,
        "sessionstore-windows-restored": True, "quit-application-granted": True,
        "quit-application": True, "sessionstore-final-state-write-complete": True,
    }))
    
    (d / "handlers.json").write_text(json.dumps({"defaultHandlersVersion": {"en-US": 4}, "mimeTypes": {}, "schemes": {}}))
    
    # Container identities
    identities = [
        {"userContextId": i+1, "public": True, "icon": icon, "color": color, "l10nID": f"userContext{label}.label"}
        for i, (icon, color, label) in enumerate([
            ("fingerprint", "blue", "Personal"), ("briefcase", "orange", "Work"),
            ("dollar", "green", "Banking"), ("cart", "pink", "Shopping")
        ])
    ]
    (d / "containers.json").write_text(json.dumps({"version": 5, "lastUserContextId": 0, "identities": identities}))
    
    # More simple configs
    (d / "broadcast-listeners.json").write_text('{"version":1,"listeners":{}}')
    (d / "extension-preferences.json").write_text("{}")
    (d / "extensions.json").write_text('{"schemaVersion":36,"addons":[],"changed":false}')
    (d / "addons.json").write_text('{"schemaVersion":5,"addons":[]}')
    (d / "shield-preference-experiments.json").write_text("{}")
    (d / "datareporting/session-state.json").write_text(
        '{"sessionId":"00000000-0000-0000-0000-000000000000","subsessionId":"00000000-0000-0000-0000-000000000000"}'
    )
    (d / "datareporting/state.json").write_text('{"version":1}')
    
    # PKCS11 and preferences
    (d / "pkcs11.txt").write_text(
        "library=\nname=NSS Internal PKCS #11 Module\n"
        "parameters=configdir=. tokenDescription=Software Security Device\n"
    )
    
    (d / "prefs.js").write_text(
        "// Mozilla User Preferences\n\n"
        f'user_pref("browser.startup.homepage_override.mstone", "133.0.2");\n'
        f'user_pref("browser.startup.homepage_override.buildID", "20251106203603");\n'
        f'user_pref("extensions.lastAppVersion", "133.0.2");\n'
        f'user_pref("network.cookie.prefsMigrated", true);\n'
        f'user_pref("toolkit.startup.last_success", {now_s});\n'
        f'user_pref("browser.migration.version", 140);\n'
    )


# ═══════════════════════════════════════════════════════════════════════════
# BINARY FILES
# ═══════════════════════════════════════════════════════════════════════════

def _write_binary_files(d, stub_lz4):
    """Write binary stub files."""
    # Empty binary files
    empty_files = [
        "datareporting/glean/db/data.safe.bin", "settings/data.safe.bin",
        "security_state/data.safe.bin", "security_state/crlite.filter",
    ]
    for f in empty_files:
        (d / f).write_bytes(b"")
    
    # LZ4 compressed files
    lz4_files = [
        "search.json.mozlz4", "addonStartup.json.lz4",
        "sessionstore.jsonlz4", "sessionstore-backups/previous.jsonlz4",
        "sessionstore-backups/upgrade.jsonlz4-20251106203603",
    ]
    for f in lz4_files:
        (d / f).write_bytes(stub_lz4)


# ═══════════════════════════════════════════════════════════════════════════
# SQLITE DATABASES
# ═══════════════════════════════════════════════════════════════════════════

def _write_sqlite_databases(d):
    """Create empty SQLite database files."""
    databases = [
        "bounce-tracking-protection.sqlite", "content-prefs.sqlite", "cookies.sqlite",
        "domain_to_categories.sqlite", "favicons.sqlite", "formhistory.sqlite",
        "permissions.sqlite", "places.sqlite", "protections.sqlite", "storage.sqlite",
    ]
    for db in databases:
        sqlite3.connect(str(d / db)).close()


# ═══════════════════════════════════════════════════════════════════════════
# SECURITY STATE FILES
# ═══════════════════════════════════════════════════════════════════════════

def _write_security_deltas(d):
    """Write security_state delta files with realistic dates."""
    dates = [f"202601{i:02d}" for i in range(18, 32)] + [f"202602{i:02d}" for i in range(1, 8)]
    
    for date in dates:
        for seq in "01":
            (d / "security_state" / f"{date}-{seq}-default.filter.delta").write_bytes(secrets.token_bytes(32))
