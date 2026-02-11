#!/usr/bin/env python3
"""
nss_crypto.py
=============
NSS encryption/decryption operations for Firefox saved passwords.
"""

import ctypes
import sys

from nss_loader import SECItem, load_nss


# ═══════════════════════════════════════════════════════════════════════════
# SECITEM HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def make_sec_item(data):
    """
    Create a SECItem from bytes, keeping the backing array alive.
    
    Args:
        data: Bytes to wrap in a SECItem
        
    Returns:
        SECItem: Configured SECItem structure
    """
    arr = (ctypes.c_ubyte * len(data))(*data)
    item = SECItem(0, ctypes.cast(arr, ctypes.c_void_p), len(data))
    item._arr = arr  # Prevent garbage collection
    return item


def read_sec_item(item):
    """
    Read bytes back from a SECItem (handles embedded nulls).
    
    Args:
        item: SECItem to read from
        
    Returns:
        bytes: Extracted data
    """
    if not item.data or item.len == 0:
        return b""
    return bytes((ctypes.c_ubyte * item.len).from_address(item.data))


# ═══════════════════════════════════════════════════════════════════════════
# ENCRYPTION/DECRYPTION
# ═══════════════════════════════════════════════════════════════════════════

def sdr_encrypt(nss, plaintext):
    """
    Encrypt plaintext using NSS PK11SDR_Encrypt.
    
    Args:
        nss: Loaded NSS library handle
        plaintext: Bytes to encrypt
        
    Returns:
        bytes: Encrypted data in NSS SDR format
        
    Raises:
        SystemExit: If encryption fails
    """
    kid = SECItem(0, None, 0)  # NULL keyid → use/create default key
    inp = make_sec_item(plaintext)
    out = SECItem(0, None, 0)
    
    rc = nss.PK11SDR_Encrypt(
        ctypes.byref(kid),
        ctypes.byref(inp),
        ctypes.byref(out),
        None
    )
    
    if rc != 0:
        sys.exit(f"[!] PK11SDR_Encrypt failed (rc={rc})")
    
    return read_sec_item(out)


def sdr_decrypt(nss, ciphertext):
    """
    Decrypt ciphertext using NSS PK11SDR_Decrypt.
    
    Args:
        nss: Loaded NSS library handle
        ciphertext: Encrypted data in NSS SDR format
        
    Returns:
        bytes: Decrypted plaintext
        
    Raises:
        SystemExit: If decryption fails
    """
    inp = make_sec_item(ciphertext)
    out = SECItem(0, None, 0)
    
    rc = nss.PK11SDR_Decrypt(
        ctypes.byref(inp),
        ctypes.byref(out),
        None
    )
    
    if rc != 0:
        sys.exit(f"[!] PK11SDR_Decrypt failed (rc={rc})")
    
    return read_sec_item(out)


# ═══════════════════════════════════════════════════════════════════════════
# HIGH-LEVEL CONTEXT MANAGER
# ═══════════════════════════════════════════════════════════════════════════

class NSSContext:
    """
    Context manager for NSS database operations.
    
    Usage:
        with NSSContext(profile_dir) as ctx:
            encrypted = ctx.encrypt(b"secret")
            decrypted = ctx.decrypt(encrypted)
    """
    
    def __init__(self, profile_dir):
        """
        Initialize NSS context for a specific profile.
        
        Args:
            profile_dir: Path to Firefox profile directory
        """
        self.profile_dir = profile_dir
        self.nss = None
        self.slot = None
    
    def __enter__(self):
        """Initialize NSS and authenticate."""
        self.nss = load_nss()
        
        sql_profile = f"sql:{self.profile_dir}".encode()
        rc = self.nss.NSS_InitReadWrite(sql_profile)
        if rc != 0:
            sys.exit(f"[!] NSS_InitReadWrite failed (rc={rc})")
        
        self.slot = self.nss.PK11_GetInternalKeySlot()
        self.nss.PK11_Authenticate(self.slot, 1, None)  # No password
        
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Clean up NSS resources."""
        if self.slot:
            self.nss.PK11_FreeSlot(self.slot)
        if self.nss:
            self.nss.NSS_Shutdown()
    
    def encrypt(self, plaintext):
        """
        Encrypt plaintext data.
        
        Args:
            plaintext: Bytes to encrypt
            
        Returns:
            bytes: Encrypted data
        """
        return sdr_encrypt(self.nss, plaintext)
    
    def decrypt(self, ciphertext):
        """
        Decrypt ciphertext data.
        
        Args:
            ciphertext: Bytes to decrypt
            
        Returns:
            bytes: Decrypted data
        """
        return sdr_decrypt(self.nss, ciphertext)
