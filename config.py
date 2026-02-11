#!/usr/bin/env python3
"""
config.py
=========
Configuration and constants for Firefox challenge generator.
"""

from pathlib import Path

# Default values
DEFAULT_PROFILE_NAME = "ipfqhp5y.pwmbg6f4.default-release"
DEFAULT_OUT = "./firefox_challenge_dist"
DEFAULT_ZIP = "./firefox_challenge.zip"

# Ubuntu library search paths (in priority order)
NSS_LIB_SEARCH_DIRS = [
    "/usr/lib/x86_64-linux-gnu",  # Ubuntu/Debian amd64
    "/usr/lib64",                  # RHEL/CentOS
    "/usr/lib",                    # Generic Linux
]

# Required NSS libraries (in load order)
NSS_LIB_NAMES = [
    "libplc4.so",
    "libplds4.so",
    "libnspr4.so",
    "libnssutil3.so",
    "libsoftokn3.so",
    "libnss3.so",
]

# ctypes constants
RTLD_GLOBAL = 0x100
