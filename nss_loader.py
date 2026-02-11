#!/usr/bin/env python3
"""
nss_loader.py
=============
NSS library loading and ctypes setup for Firefox profile encryption.
"""

import ctypes
import glob
import os
import sys

from config import NSS_LIB_NAMES, NSS_LIB_SEARCH_DIRS, RTLD_GLOBAL


# ═══════════════════════════════════════════════════════════════════════════
# NSS STRUCTURES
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


# ═══════════════════════════════════════════════════════════════════════════
# LIBRARY DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════

def find_nss_libraries():
    """
    Find NSS libraries on the system, trying multiple common paths.
    
    Returns:
        list: List of absolute paths to found NSS libraries
    """
    found_libs = []
    
    for lib_name in NSS_LIB_NAMES:
        lib_found = False
        
        # Try exact path match first
        for search_dir in NSS_LIB_SEARCH_DIRS:
            lib_path = os.path.join(search_dir, lib_name)
            if os.path.exists(lib_path):
                found_libs.append(lib_path)
                lib_found = True
                break
        
        # Try glob pattern if exact match failed
        if not lib_found:
            for search_dir in NSS_LIB_SEARCH_DIRS:
                pattern = os.path.join(search_dir, lib_name + "*")
                matches = glob.glob(pattern)
                if matches:
                    found_libs.append(matches[0])
                    lib_found = True
                    break
        
        if not lib_found:
            print(f"  [warn] Not found: {lib_name}", file=sys.stderr)
    
    return found_libs


# ═══════════════════════════════════════════════════════════════════════════
# LIBRARY LOADING
# ═══════════════════════════════════════════════════════════════════════════

def load_nss():
    """
    Load all NSS libraries in dependency order, return libnss3 handle.
    
    Returns:
        ctypes.CDLL: Handle to libnss3.so with configured function signatures
        
    Raises:
        SystemExit: If NSS libraries cannot be found or loaded
    """
    lib_paths = find_nss_libraries()
    
    if not lib_paths:
        sys.exit(
            "[!] Could not find NSS libraries.\n"
            "    Install with: sudo apt install libnss3 libnss3-tools"
        )
    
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
    _configure_nss_signatures(nss)
    
    return nss


def _configure_nss_signatures(nss):
    """Configure ctypes function signatures for NSS library calls."""
    SECItemPtr = ctypes.POINTER(SECItem)
    SlotInfoPtr = ctypes.POINTER(PK11SlotInfo)
    
    # NSS initialization and shutdown
    nss.NSS_InitReadWrite.restype = ctypes.c_int
    nss.NSS_InitReadWrite.argtypes = [ctypes.c_char_p]
    
    nss.NSS_Shutdown.restype = ctypes.c_int
    nss.NSS_Shutdown.argtypes = []
    
    # PK11 slot operations
    nss.PK11_GetInternalKeySlot.restype = SlotInfoPtr
    nss.PK11_GetInternalKeySlot.argtypes = []
    
    nss.PK11_Authenticate.restype = ctypes.c_int
    nss.PK11_Authenticate.argtypes = [SlotInfoPtr, ctypes.c_int, ctypes.c_void_p]
    
    nss.PK11_FreeSlot.restype = None
    nss.PK11_FreeSlot.argtypes = [SlotInfoPtr]
    
    # SDR encryption/decryption
    nss.PK11SDR_Encrypt.restype = ctypes.c_int
    nss.PK11SDR_Encrypt.argtypes = [SECItemPtr, SECItemPtr, SECItemPtr, ctypes.c_void_p]
    
    nss.PK11SDR_Decrypt.restype = ctypes.c_int
    nss.PK11SDR_Decrypt.argtypes = [SECItemPtr, SECItemPtr, ctypes.c_void_p]
