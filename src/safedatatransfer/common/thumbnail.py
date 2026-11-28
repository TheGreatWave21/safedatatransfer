"""The thumbnail Windows Explorer shows for a file (photos, videos, PDFs, ...), as RGB pixels.

Uses the Windows shell (IShellItemImageFactory) through ctypes: no extra packages, and every
format Explorer can preview works here too. Nothing is opened in another program and
nothing is executed; it is the same as looking at the file in an Explorer folder.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes


class _GUID(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_uint32), ("d2", ctypes.c_uint16), ("d3", ctypes.c_uint16),
                ("d4", ctypes.c_ubyte * 8)]


def _guid(s: str) -> _GUID:
    import uuid
    u = uuid.UUID(s)
    g = _GUID()
    g.d1, g.d2, g.d3 = u.fields[0], u.fields[1], u.fields[2]
    g.d4[:] = list(u.bytes[8:])
    return g


class _BITMAP(ctypes.Structure):
    _fields_ = [("bmType", ctypes.c_long), ("bmWidth", ctypes.c_long),
                ("bmHeight", ctypes.c_long), ("bmWidthBytes", ctypes.c_long),
                ("bmPlanes", ctypes.c_uint16), ("bmBitsPixel", ctypes.c_uint16),
                ("bmBits", ctypes.c_void_p)]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", ctypes.c_uint32), ("biWidth", ctypes.c_long),
                ("biHeight", ctypes.c_long), ("biPlanes", ctypes.c_uint16),
                ("biBitCount", ctypes.c_uint16), ("biCompression", ctypes.c_uint32),
                ("biSizeImage", ctypes.c_uint32), ("biXPelsPerMeter", ctypes.c_long),
                ("biYPelsPerMeter", ctypes.c_long), ("biClrUsed", ctypes.c_uint32),
                ("biClrImportant", ctypes.c_uint32)]


_IID_IShellItemImageFactory = "bcc18b79-ba16-442f-80c4-8a59c30c463b"
SIIGBF_BIGGERSIZEOK = 0x1
SIIGBF_THUMBNAILONLY = 0x8  # a real preview or nothing: never just the file-type icon


def shell_thumbnail(path: str, size: int = 256) -> tuple[int, int, bytes] | None:
    """(width, height, RGB bytes) of the file's thumbnail, or None when Windows has none."""
    if sys.platform != "win32":
        return None
    ole32 = ctypes.WinDLL("ole32")
    shell32 = ctypes.WinDLL("shell32")
    gdi32 = ctypes.WinDLL("gdi32")
    user32 = ctypes.WinDLL("user32")
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    shell32.SHCreateItemFromParsingName.argtypes = [
        ctypes.c_wchar_p, ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)]
    shell32.SHCreateItemFromParsingName.restype = ctypes.c_long
    gdi32.GetObjectW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    gdi32.GetDIBits.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint,
                                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
    gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
    user32.GetDC.argtypes = [ctypes.c_void_p]
    user32.GetDC.restype = ctypes.c_void_p
    user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    initialized = ole32.CoInitializeEx(None, 0x2) in (0, 1)  # STA; S_FALSE = already done
    factory = ctypes.c_void_p()
    try:
        iid = _guid(_IID_IShellItemImageFactory)
        if shell32.SHCreateItemFromParsingName(str(path), None, ctypes.byref(iid),
                                               ctypes.byref(factory)) != 0 or not factory:
            return None
        vtbl = ctypes.cast(ctypes.cast(factory, ctypes.POINTER(ctypes.c_void_p))[0],
                           ctypes.POINTER(ctypes.c_void_p))
        get_image = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.SIZE,
                                       ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))(vtbl[3])
        release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])
        hbmp = ctypes.c_void_p()
        try:
            hr = get_image(factory, wintypes.SIZE(size, size),
                           SIIGBF_BIGGERSIZEOK | SIIGBF_THUMBNAILONLY, ctypes.byref(hbmp))
        finally:
            release(factory)
        if hr != 0 or not hbmp:
            return None
        try:
            return _pixels(gdi32, user32, hbmp)
        finally:
            gdi32.DeleteObject(hbmp)
    except OSError:
        return None
    finally:
        if initialized:
            ole32.CoUninitialize()


def _pixels(gdi32, user32, hbmp) -> tuple[int, int, bytes] | None:
    bm = _BITMAP()
    if not gdi32.GetObjectW(hbmp, ctypes.sizeof(bm), ctypes.byref(bm)):
        return None
    w, h = bm.bmWidth, abs(bm.bmHeight)
    if not (0 < w <= 4096 and 0 < h <= 4096):
        return None
    info = _BITMAPINFOHEADER(biSize=ctypes.sizeof(_BITMAPINFOHEADER), biWidth=w,
                             biHeight=-h, biPlanes=1, biBitCount=32)  # top-down BGRA
    buf = (ctypes.c_ubyte * (w * h * 4))()
    dc = user32.GetDC(None)
    try:
        if gdi32.GetDIBits(dc, hbmp, 0, h, buf, ctypes.byref(info), 0) != h:
            return None
    finally:
        user32.ReleaseDC(None, dc)
    raw = bytes(buf)
    rgb = bytearray(w * h * 3)
    rgb[0::3] = raw[2::4]
    rgb[1::3] = raw[1::4]
    rgb[2::3] = raw[0::4]
    return w, h, bytes(rgb)
