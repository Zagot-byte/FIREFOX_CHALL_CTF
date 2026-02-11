#!/usr/bin/env python3
"""
make_firefox_chall.py
=====================
Generates a CTF Firefox saved-password challenge, solvable with:
    python3 firefox_decrypt.py <profile_path>

Usage:
    python3 make_firefox_chall.py \
        --url     https://vault.example.com \
        --user    administrator \
        --flag    "CTF{y0ur_fl4g_h3r3}" \
        --out     ./challenge_dist

Requirements (Linux/Ubuntu):
    libnss3-tools   (certutil)  →  apt install libnss3-tools
    libnss3         (libnss3.so) →  apt install libnss3

How it works:
    1. Uses `certutil` to create a real NSS database (cert9.db + key4.db)
    2. Calls NSS_InitReadWrite + PK11SDR_Encrypt via ctypes to encrypt the
       username and password — producing ciphertext in the EXACT format that
       firefox_decrypt expects (NSS SDR format, not hand-crafted PBES2)
    3. Writes a valid logins.json referencing that profile's NSS key
    4. Adds all realistic stub files (prefs.js, places.sqlite, security_state/, etc.)
    5. Zips everything into a distributable archive

The challenge flow for players:
    1. Unzip the archive
    2. Run:  python3 firefox_decrypt.py AppData/Roaming/Mozilla/Firefox/Profiles/<profile>/
    3. Press Enter (no Primary Password)
    4. Read the decrypted credentials, log into the target site
"""

import argparse
import base64
import ctypes
import glob
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 1: CONFIGURATION AND DEFAULTS
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_PROFILE_NAME = "ipfqhp5y.pwmbg6f4.default-release"
DEFAULT_OUT = "./firefox_challenge_dist"
DEFAULT_ZIP = "./firefox_challenge.zip"

# Ubuntu 22.04 library paths (x86_64)
NSS_LIB_PATHS = [
    "/usr/lib/x86_64-linux-gnu/libplc4.so",
    "/usr/lib/x86_64-linux-gnu/libplds4.so",
    "/usr/lib/x86_64-linux-gnu/libnspr4.so",
    "/usr/lib/x86_64-linux-gnu/libnssutil3.so",
    "/usr/lib/x86_64-linux-gnu/libsoftokn3.so",
    "/usr/lib/x86_64-linux-gnu/libnss3.so",
]

RTLD_GLOBAL = 0x100


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 2: NSS STRUCTURES AND LIBRARY LOADING
# ═══════════════════════════════════════════════════════════════════════════

class SECItem(ctypes.Structure):
    """Mirrors the SECItem struct in NSS."""
    _fields_ = [
        ("type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_uint),
    ]


class PK11SlotInfo(ctypes.Structure):
    """Opaque NSS slot handle."""
    pass


def find_nss_libraries():
    """Find NSS libraries on the system, trying multiple common paths."""
    lib_names = ["libplc4.so", "libplds4.so", "libnspr4.so", 
                 "libnssutil3.so", "libsoftokn3.so", "libnss3.so"]
    
    search_dirs = [
        "/usr/lib/x86_64-linux-gnu",  # Ubuntu/Debian amd64
        "/usr/lib64",                  # RHEL/CentOS
        "/usr/lib",                    # Generic
    ]
    
    found_libs = []
    for lib_name in lib_names:
        lib_found = False
        for search_dir in search_dirs:
            lib_path = os.path.join(search_dir, lib_name)
            if os.path.exists(lib_path):
                found_libs.append(lib_path)
                lib_found = True
                break
        
        if not lib_found:
            # Try glob pattern
            for search_dir in search_dirs:
                pattern = os.path.join(search_dir, lib_name + "*")
                matches = glob.glob(pattern)
                if matches:
                    found_libs.append(matches[0])
                    lib_found = True
                    break
        
        if not lib_found:
            print(f"  [warn] Not found: {lib_name}", file=sys.stderr)
    
    return found_libs


def load_nss():
    """Load all NSS libraries in dependency order, return libnss3 handle."""
    lib_paths = find_nss_libraries()
    
    if not lib_paths:
        sys.exit("[!] Could not find NSS libraries. Install with: sudo apt install libnss3")
    
    nss = None
    for lib_path in lib_paths:
        try:
            loaded = ctypes.CDLL(lib_path, mode=RTLD_GLOBAL)
            if "libnss3.so" in lib_path:
                nss = loaded
        except Exception as e:
            print(f"  [warn] Failed to load {lib_path}: {e}", file=sys.stderr)
            continue
    
    if nss is None:
        sys.exit("[!] Could not load libnss3.so - install libnss3 and try again.")
    
    # Configure function signatures
    SECItemPtr = ctypes.POINTER(SECItem)
    SlotInfoPtr = ctypes.POINTER(PK11SlotInfo)
    
    nss.NSS_InitReadWrite.restype = ctypes.c_int
    nss.NSS_InitReadWrite.argtypes = [ctypes.c_char_p]
    
    nss.NSS_Shutdown.restype = ctypes.c_int
    nss.NSS_Shutdown.argtypes = []
    
    nss.PK11_GetInternalKeySlot.restype = SlotInfoPtr
    nss.PK11_GetInternalKeySlot.argtypes = []
    
    nss.PK11_Authenticate.restype = ctypes.c_int
    nss.PK11_Authenticate.argtypes = [SlotInfoPtr, ctypes.c_int, ctypes.c_void_p]
    
    nss.PK11_FreeSlot.restype = None
    nss.PK11_FreeSlot.argtypes = [SlotInfoPtr]
    
    nss.PK11SDR_Encrypt.restype = ctypes.c_int
    nss.PK11SDR_Encrypt.argtypes = [SECItemPtr, SECItemPtr, SECItemPtr, ctypes.c_void_p]
    
    nss.PK11SDR_Decrypt.restype = ctypes.c_int
    nss.PK11SDR_Decrypt.argtypes = [SECItemPtr, SECItemPtr, ctypes.c_void_p]
    
    return nss


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 3: NSS ENCRYPTION/DECRYPTION OPERATIONS
# ═══════════════════════════════════════════════════════════════════════════

def _make_item(data):
    """Create a SECItem from bytes, keeping the backing array alive."""
    arr = (ctypes.c_ubyte * len(data))(*data)
    item = SECItem(0, ctypes.cast(arr, ctypes.c_void_p), len(data))
    item._arr = arr  # prevent GC
    return item


def _read_item(item):
    """Read bytes back from a SECItem (handles embedded nulls)."""
    if not item.data or item.len == 0:
        return b""
    return bytes((ctypes.c_ubyte * item.len).from_address(item.data))


def sdr_encrypt(nss, plaintext):
    """Encrypt plaintext using NSS PK11SDR_Encrypt."""
    kid = SECItem(0, None, 0)
    inp = _make_item(plaintext)
    out = SECItem(0, None, 0)
    
    rc = nss.PK11SDR_Encrypt(ctypes.byref(kid), ctypes.byref(inp),
                             ctypes.byref(out), None)
    if rc != 0:
        sys.exit(f"[!] PK11SDR_Encrypt failed (rc={rc})")
    
    return _read_item(out)


def sdr_decrypt(nss, ciphertext):
    """Decrypt ciphertext using NSS PK11SDR_Decrypt."""
    inp = _make_item(ciphertext)
    out = SECItem(0, None, 0)
    
    rc = nss.PK11SDR_Decrypt(ctypes.byref(inp), ctypes.byref(out), None)
    if rc != 0:
        sys.exit(f"[!] PK11SDR_Decrypt failed (rc={rc})")
    
    return _read_item(out)


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 4: FIREFOX PROFILE STUB FILES GENERATION
# ═══════════════════════════════════════════════════════════════════════════

def write_stub_files(profile_dir, now_ms):
    """Write all realistic Firefox profile stub files."""
    d = profile_dir
    now_s = now_ms // 1000
    stub_lz4 = b"mozLz40\x00" + b"\x00" * 8
    
    # Text configuration files
    (d / "compatibility.ini").write_text(
        "[Compatibility]\n"
        "LastVersion=133.0.2_20250203190836/133.0.2\n"
        "LastOSABI=WINNT_x86_64-msvc\n"
        "LastPlatformDir=C:\\Program Files\\Mozilla Firefox\\browser\n"
        "LastAppDir=C:\\Program Files\\Mozilla Firefox\\browser\n"
    )
    
    (d / "times.json").write_text(json.dumps({
        "created": now_ms - 86400000 * 30,
        "firstUse": now_ms - 86400000 * 28,
    }))
    
    (d / "xulstore.json").write_text("{}")
    
    (d / "sessionCheckpoints.json").write_text(json.dumps({
        "profile-after-change": True,
        "final-ui-startup": True,
        "sessionstore-windows-restored": True,
        "quit-application-granted": True,
        "quit-application": True,
        "sessionstore-final-state-write-complete": True,
    }))
    
    (d / "handlers.json").write_text(json.dumps({
        "defaultHandlersVersion": {"en-US": 4},
        "mimeTypes": {}, "schemes": {},
    }))
    
    (d / "containers.json").write_text(json.dumps({
        "version": 5, "lastUserContextId": 0,
        "identities": [
            {"userContextId": 1, "public": True, "icon": "fingerprint",
             "color": "blue", "l10nID": "userContextPersonal.label"},
            {"userContextId": 2, "public": True, "icon": "briefcase",
             "color": "orange", "l10nID": "userContextWork.label"},
            {"userContextId": 3, "public": True, "icon": "dollar",
             "color": "green", "l10nID": "userContextBanking.label"},
            {"userContextId": 4, "public": True, "icon": "cart",
             "color": "pink", "l10nID": "userContextShopping.label"},
        ],
    }))
    
    (d / "broadcast-listeners.json").write_text('{"version":1,"listeners":{}}')
    (d / "extension-preferences.json").write_text("{}")
    (d / "extensions.json").write_text('{"schemaVersion":36,"addons":[],"changed":false}')
    (d / "addons.json").write_text('{"schemaVersion":5,"addons":[]}')
    (d / "shield-preference-experiments.json").write_text("{}")
    
    (d / "datareporting/session-state.json").write_text(
        '{"sessionId":"00000000-0000-0000-0000-000000000000",'
        '"subsessionId":"00000000-0000-0000-0000-000000000000"}'
    )
    
    (d / "datareporting/state.json").write_text('{"version":1}')
    
    (d / "pkcs11.txt").write_text(
        "library=\n"
        "name=NSS Internal PKCS #11 Module\n"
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
    
    # Binary stubs
    for f in [
        "datareporting/glean/db/data.safe.bin",
        "settings/data.safe.bin",
        "security_state/data.safe.bin",
        "security_state/crlite.filter",
    ]:
        (d / f).write_bytes(b"")
    
    for f in [
        "search.json.mozlz4",
        "addonStartup.json.lz4",
        "sessionstore.jsonlz4",
        "sessionstore-backups/previous.jsonlz4",
    ]:
        (d / f).write_bytes(stub_lz4)
    
    (d / "sessionstore-backups/upgrade.jsonlz4-20251106203603").write_bytes(stub_lz4)
    
    # SQLite databases
    for db in [
        "bounce-tracking-protection.sqlite",
        "content-prefs.sqlite",
        "cookies.sqlite",
        "domain_to_categories.sqlite",
        "favicons.sqlite",
        "formhistory.sqlite",
        "permissions.sqlite",
        "places.sqlite",
        "protections.sqlite",
        "storage.sqlite",
    ]:
        sqlite3.connect(str(d / db)).close()
    
    # security_state delta files
    dates = [
        "20260118", "20260119", "20260120", "20260121", "20260122", "20260123",
        "20260124", "20260125", "20260126", "20260127", "20260128", "20260129",
        "20260130", "20260131", "20260201", "20260202", "20260203", "20260204",
        "20260205", "20260206", "20260207",
    ]
    for date in dates:
        for seq in "01":
            (d / "security_state" / f"{date}-{seq}-default.filter.delta").write_bytes(
                secrets.token_bytes(32)
            )


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 5: MAIN PROFILE BUILDER
# ═══════════════════════════════════════════════════════════════════════════

def build_profile(target_url, username, password, out_dir, profile_name, zip_path):
    """Build the complete Firefox profile with encrypted credentials."""
    
    profile_dir = out_dir / "AppData/Roaming/Mozilla/Firefox/Profiles" / profile_name
    ff_dir = out_dir / "AppData/Roaming/Mozilla/Firefox"
    
    # ── Step 1: Create directory structure ────────────────────────────────
    print("[1/7] Creating directory skeleton...")
    shutil.rmtree(out_dir, ignore_errors=True)
    for sub in [
        "datareporting/glean/db",
        "datareporting/glean/events",
        "datareporting/glean/pending_pings",
        "security_state",
        "sessionstore-backups",
        "settings",
        "bookmarkbackups",
        "extension-store",
    ]:
        (profile_dir / sub).mkdir(parents=True)
    
    # ── Step 2: Create NSS database via certutil ──────────────────────────
    print("[2/7] Creating NSS database (certutil)...")
    r = subprocess.run(
        ["certutil", "-N", "-d", f"sql:{profile_dir}", "--empty-password"],
        capture_output=True,
    )
    if r.returncode != 0:
        sys.exit(f"[!] certutil failed: {r.stderr.decode()}\n"
                 "    Install with: sudo apt install libnss3-tools")
    
    # ── Step 3: Encrypt credentials with NSS ──────────────────────────────
    print("[3/7] Loading NSS and encrypting credentials...")
    nss = load_nss()
    
    sql_profile = f"sql:{profile_dir}".encode()
    rc = nss.NSS_InitReadWrite(sql_profile)
    if rc != 0:
        sys.exit(f"[!] NSS_InitReadWrite failed (rc={rc})")
    
    slot = nss.PK11_GetInternalKeySlot()
    nss.PK11_Authenticate(slot, 1, None)
    nss.PK11_FreeSlot(slot)
    
    enc_user_raw = sdr_encrypt(nss, username.encode())
    enc_pass_raw = sdr_encrypt(nss, password.encode())
    
    # Round-trip verification
    assert sdr_decrypt(nss, enc_user_raw).decode() == username, "Username round-trip FAILED"
    assert sdr_decrypt(nss, enc_pass_raw).decode() == password, "Password round-trip FAILED"
    print("      Round-trip check: PASSED ✓")
    
    nss.NSS_Shutdown()
    
    enc_user_b64 = base64.b64encode(enc_user_raw).decode()
    enc_pass_b64 = base64.b64encode(enc_pass_raw).decode()
    
    # Verify SDR key was created
    rows = sqlite3.connect(str(profile_dir / "key4.db")).execute(
        "SELECT COUNT(*) FROM nssPrivate"
    ).fetchone()[0]
    assert rows > 0, "[!] nssPrivate is empty — SDR key not created"
    print(f"      SDR key in nssPrivate: {rows} row(s) ✓")
    
    # ── Step 4: Write logins.json ──────────────────────────────────────────
    print("[4/7] Writing logins.json...")
    now_ms = int(time.time() * 1000)
    logins_data = {
        "nextId": 2,
        "logins": [{
            "id": 1,
            "hostname": target_url,
            "httpRealm": None,
            "formSubmitURL": target_url.rstrip("/") + "/admin",
            "usernameField": "username",
            "passwordField": "password",
            "encryptedUsername": enc_user_b64,
            "encryptedPassword": enc_pass_b64,
            "guid": "{a1b2c3d4-e5f6-7890-abcd-ef1234567890}",
            "encType": 1,
            "timeCreated": now_ms - 86400000 * 14,
            "timeLastUsed": now_ms - 3600000 * 2,
            "timePasswordChanged": now_ms - 86400000 * 14,
            "timesUsed": 7,
        }],
        "potentiallyVulnerablePasswords": [],
        "dismissedBreachAlertsByLoginGUID": {},
        "version": 3,
    }
    (profile_dir / "logins.json").write_text(json.dumps(logins_data, indent=2))
    
    # ── Step 5: Write profiles.ini and stub files ─────────────────────────
    print("[5/7] Writing profiles.ini and stub files...")
    ff_dir.mkdir(parents=True, exist_ok=True)
    (ff_dir / "profiles.ini").write_text(
        "[General]\nStartWithLastProfile=1\nVersion=2\n\n"
        "[Profile0]\nName=default-release\nIsRelative=1\n"
        f"Path=Profiles/{profile_name}\nDefault=1\n"
    )
    
    write_stub_files(profile_dir, now_ms)
    
    # ── Step 6: Package as zip ─────────────────────────────────────────────
    print("[6/7] Packaging into zip archive...")
    zip_path.unlink(missing_ok=True)
    with zipfile.ZipFile(str(zip_path), "w", zipfile.ZIP_DEFLATED) as zf:
        for f in out_dir.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(out_dir))
    
    print(f"[7/7] Done → {zip_path} ({zip_path.stat().st_size // 1024} KB)\n")
    
    # ── Step 7: Print summary ──────────────────────────────────────────────
    print_summary(target_url, username, password, profile_name, zip_path)


def print_summary(url, username, password, profile_name, zip_path):
    """Print formatted challenge summary."""
    line = "─" * 60
    print(f"┌{line}┐")
    print(f"│{'CTF CHALLENGE READY':^60}│")
    print(f"├{line}┤")
    print(f"│  Archive  : {str(zip_path):<46}│")
    print(f"│  URL      : {url:<46}│")
    print(f"│  Username : {username:<46}│")
    print(f"│  Flag     : {password:<46}│")
    print(f"├{line}┤")
    print(f"│  Solve:                                                    │")
    print(f"│  $ python3 firefox_decrypt.py \\                           │")
    print(f"│      AppData/Roaming/Mozilla/Firefox/Profiles/            │")
    print(f"│      {profile_name:<54}│")
    print(f"│  Primary Password: [press Enter]                          │")
    print(f"└{line}┘")


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 6: CLI ARGUMENT PARSING
# ═══════════════════════════════════════════════════════════════════════════

def parse_args():
    """Parse command-line arguments."""
    p = argparse.ArgumentParser(
        description="Generate a CTF Firefox saved-password challenge",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic usage
  python3 make_firefox_chall.py \\
      --url  https://vault.cyventura.site \\
      --user administrator \\
      --flag "CTF{D0ES_TH!S_ST4LL3D_y0U}"

  # Custom output paths
  python3 make_firefox_chall.py \\
      --url  https://internal.corp \\
      --user admin \\
      --flag "FLAG{hunter2}" \\
      --out  ./dist \\
      --zip  ./my_challenge.zip
"""
    )
    p.add_argument("--url", required=True, help="Target website URL")
    p.add_argument("--user", required=True, help="Saved username")
    p.add_argument("--flag", required=True, help="Saved password / flag value")
    p.add_argument("--out", default=DEFAULT_OUT,
                   help=f"Output directory (default: {DEFAULT_OUT})")
    p.add_argument("--zip", default=DEFAULT_ZIP,
                   help=f"Output zip path (default: {DEFAULT_ZIP})")
    p.add_argument("--profile-name", default=DEFAULT_PROFILE_NAME,
                   help=f"Profile folder name (default: {DEFAULT_PROFILE_NAME})")
    return p.parse_args()


# ═══════════════════════════════════════════════════════════════════════════
# SECTION 7: MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    args = parse_args()
    build_profile(
        target_url=args.url,
        username=args.user,
        password=args.flag,
        out_dir=Path(args.out),
        profile_name=args.profile_name,
        zip_path=Path(args.zip),
    )
