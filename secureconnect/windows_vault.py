"""Current-user Windows DPAPI for the local identity and optional saved session."""

import ctypes as ct
import os
from ctypes import wintypes


class _Blob(ct.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ct.POINTER(ct.c_ubyte))]


def _transform(data, purpose, encrypt):
    if os.name != "nt":
        raise OSError("The enterprise desktop vault requires Windows DPAPI.")
    crypt = ct.WinDLL("crypt32", use_last_error=True)
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    operation = crypt.CryptProtectData if encrypt else crypt.CryptUnprotectData
    description = wintypes.LPCWSTR if encrypt else ct.POINTER(wintypes.LPWSTR)
    operation.argtypes = [ct.POINTER(_Blob), description, ct.POINTER(_Blob), ct.c_void_p, ct.c_void_p,
                          wintypes.DWORD, ct.POINTER(_Blob)]
    operation.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ct.c_void_p]
    kernel.LocalFree.restype = ct.c_void_p
    source_bytes = (ct.c_ubyte * len(data)).from_buffer_copy(data)
    purpose_bytes = (ct.c_ubyte * len(purpose)).from_buffer_copy(purpose)
    source = _Blob(len(data), source_bytes)
    entropy = _Blob(len(purpose), purpose_bytes)
    result = _Blob()
    if not operation(ct.byref(source), None, ct.byref(entropy), None, None, 1, ct.byref(result)):
        raise ct.WinError(ct.get_last_error())
    try:
        return ct.string_at(result.data, result.size)
    finally:
        ct.memset(result.data, 0, result.size)
        ct.memset(source_bytes, 0, len(data))
        kernel.LocalFree(result.data)


def protect(data, purpose):
    return _transform(data, purpose, True)


def unprotect(data, purpose):
    return _transform(data, purpose, False)
