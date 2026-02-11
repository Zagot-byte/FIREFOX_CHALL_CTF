#!/usr/bin/env python3
"""
profile_builder.py
==================
Firefox profile builder for CTF challenges.
"""

import base64
import json
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from nss_crypto import NSSContext
from stub_files import write_stub_files


class ProfileBuilder:
    """Builds a complete Firefox profile with encrypted credentials."""
    
    def __init__(self, out_dir, profile_name):
        """
        Initialize the profile builder.
        
        Args:
            out_dir: Output directory for the profile
            profile_name: Firefox profile folder name
        """
        self.out_dir = Path(out_dir)
        self.profile_name = profile_name
        self.profile_dir = (
            self.out_dir / 
            "AppData/Roaming/Mozilla/Firefox/Profiles" / 
            profile_name
        )
        self.ff_dir = self.out_dir / "AppData/Roaming/Mozilla/Firefox"
    
    def build(self, target_url, username, password):
        """Build the complete Firefox profile."""
        print("[1/6] Creating directory skeleton...")
        self._create_directories()
        
        print("[2/6] Creating NSS database (certutil)...")
        self._create_nss_database()
        
        print("[3/6] Encrypting credentials...")
        enc_user_b64, enc_pass_b64 = self._encrypt_credentials(username, password)
        
        print("[4/6] Writing logins.json...")
        self._write_logins_json(target_url, enc_user_b64, enc_pass_b64)
        
        print("[5/6] Writing profile files...")
        self._write_profiles_ini()
        self._write_stub_files()
        
        print("[6/6] Build complete!")
    
    def package(self, zip_path):
        """Package the profile into a zip archive."""
        zip_file = Path(zip_path)
        print(f"[+] Packaging {zip_file.name}...")
        
        zip_file.unlink(missing_ok=True)
        with zipfile.ZipFile(str(zip_file), "w", zipfile.ZIP_DEFLATED) as zf:
            for f in self.out_dir.rglob("*"):
                if f.is_file():
                    zf.write(f, f.relative_to(self.out_dir))
        
        print(f"    → {zip_file} ({zip_file.stat().st_size // 1024} KB)")
    
    # ═══════════════════════════════════════════════════════════════════════
    # PRIVATE METHODS
    # ═══════════════════════════════════════════════════════════════════════
    
    def _create_directories(self):
        """Create the Firefox profile directory structure."""
        shutil.rmtree(self.out_dir, ignore_errors=True)
        
        subdirs = [
            "datareporting/glean/db",
            "datareporting/glean/events",
            "datareporting/glean/pending_pings",
            "security_state",
            "sessionstore-backups",
            "settings",
            "bookmarkbackups",
            "extension-store",
        ]
        
        for subdir in subdirs:
            (self.profile_dir / subdir).mkdir(parents=True)
    
    def _create_nss_database(self):
        """Create NSS database using certutil."""
        result = subprocess.run(
            ["certutil", "-N", "-d", f"sql:{self.profile_dir}", "--empty-password"],
            capture_output=True,
        )
        
        if result.returncode != 0:
            sys.exit(
                f"[!] certutil failed: {result.stderr.decode()}\n"
                "    Install with: sudo apt install libnss3-tools"
            )
    
    def _encrypt_credentials(self, username, password):
        """
        Encrypt username and password using NSS.
        
        Args:
            username: Username to encrypt
            password: Password to encrypt
            
        Returns:
            tuple: (base64_encrypted_username, base64_encrypted_password)
        """
        with NSSContext(str(self.profile_dir)) as nss:
            enc_user_raw = nss.encrypt(username.encode())
            enc_pass_raw = nss.encrypt(password.encode())
            
            # Round-trip verification
            assert nss.decrypt(enc_user_raw).decode() == username, \
                "Username round-trip FAILED"
            assert nss.decrypt(enc_pass_raw).decode() == password, \
                "Password round-trip FAILED"
            print("      Round-trip check: PASSED ✓")
        
        # Verify SDR key was created
        self._verify_sdr_key()
        
        # Return base64-encoded versions
        enc_user_b64 = base64.b64encode(enc_user_raw).decode()
        enc_pass_b64 = base64.b64encode(enc_pass_raw).decode()
        
        return enc_user_b64, enc_pass_b64
    
    def _verify_sdr_key(self):
        """Verify that the SDR key was created in nssPrivate."""
        key_db_path = self.profile_dir / "key4.db"
        conn = sqlite3.connect(str(key_db_path))
        rows = conn.execute("SELECT COUNT(*) FROM nssPrivate").fetchone()[0]
        conn.close()
        
        assert rows > 0, "[!] nssPrivate is empty — SDR key not created"
        print(f"      SDR key in nssPrivate: {rows} row(s) ✓")
    
    def _write_logins_json(self, target_url, enc_user_b64, enc_pass_b64):
        """Write the logins.json file with encrypted credentials."""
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
        
        logins_path = self.profile_dir / "logins.json"
        logins_path.write_text(json.dumps(logins_data, indent=2))
    
    def _write_profiles_ini(self):
        """Write the profiles.ini file."""
        self.ff_dir.mkdir(parents=True, exist_ok=True)
        
        profiles_ini_content = (
            "[General]\n"
            "StartWithLastProfile=1\n"
            "Version=2\n\n"
            "[Profile0]\n"
            "Name=default-release\n"
            "IsRelative=1\n"
            f"Path=Profiles/{self.profile_name}\n"
            "Default=1\n"
        )
        
        (self.ff_dir / "profiles.ini").write_text(profiles_ini_content)
    
    def _write_stub_files(self):
        """Write all stub files."""
        now_ms = int(time.time() * 1000)
        write_stub_files(self.profile_dir, now_ms)
