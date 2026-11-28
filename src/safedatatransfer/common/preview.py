"""See what a file is without opening it in another program: a small picture for photos and
videos, the first lines of text files, the contents list of a zip, plus size and place.

Shared by the full-screen UI, `sdt drop receive` and `sdt preview`. Nothing here runs or
opens the file in another program; received files are untrusted, so text is cleaned of
control characters before it is shown (no terminal escape tricks).
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from rich.console import Group, RenderableType
from rich.text import Text

from safedatatransfer.common.drives import human_size
from safedatatransfer.common.text import clean_text
from safedatatransfer.common.thumbnail import shell_thumbnail

_KINDS = {
    "Photo": "jpg jpeg png gif bmp webp heic heif tif tiff ico svg raw cr2 nef arw dng",
    "Video": "mp4 mov m4v avi mkv wmv webm 3gp mts",
    "Audio": "mp3 m4a wav flac aac ogg wma opus",
    "PDF": "pdf",
    "Document": "doc docx odt rtf xls xlsx ods csv ppt pptx odp pages numbers key",
    "Archive": "zip 7z rar tar gz tgz bz2 xz",
    "Program": "exe msi bat cmd com scr pif ps1 psm1 vbs vbe js jse wsf wsh hta lnk url scf "
               "reg dll cpl jar appx msix msixbundle library-ms searchconnector-ms "
               "settingcontent-ms theme themepack application appref-ms",
    "Text": "txt md log json xml yaml yml ini cfg toml py c h cpp cs java html htm css sql srt",
}
KIND_OF = {ext: kind for kind, exts in _KINDS.items() for ext in exts.split()}

TEXT_SAMPLE = 64 * 1024
# Only these get a thumbnail from Windows. Shortcut-like files (.url, .lnk, .scf, ...) are
# never handed to the shell: their icon can point to another computer, which Windows
# would then contact. Unknown types get no thumbnail either.
PICTURE_KINDS = {"Photo", "Video", "PDF", "Document"}
ZIP_MAX_LIST = 100_000


@dataclass
class Preview:
    path: Path
    kind: str
    size: int = 0
    modified: float = 0.0
    details: list[str] = field(default_factory=list)   # "4032 × 3024", "zip, 12 items"
    picture: tuple[int, int, bytes] | None = None       # (w, h, RGB) thumbnail
    lines: list[str] | None = None                       # first lines of a text file
    note: str = ""                                        # warning, e.g. for programs
    error: str = ""


def kind_of(path: Path) -> str:
    return KIND_OF.get(path.suffix.lower().lstrip("."), "File")


def describe(path: Path, picture: bool = True, max_lines: int = 40) -> Preview:
    """Everything needed to show the file. picture=False skips the thumbnail (faster)."""
    path = Path(path)
    p = Preview(path, "Folder" if path.is_dir() else kind_of(path))
    try:
        st = path.stat()
        p.size, p.modified = st.st_size, st.st_mtime
    except OSError as e:
        p.error = f"Cannot read it: {e.strerror or e}"
        return p
    if p.kind == "Folder":
        return p
    try:
        if p.kind == "Photo" and (dims := image_size(path)):
            p.details.append(f"{dims[0]} × {dims[1]} pixels")
        if p.kind == "Archive" and zipfile.is_zipfile(path):
            p.details.append(zip_summary(path))
        if p.kind == "Program":
            p.note = ("A program or script. It came from another PC: only run it if you "
                      "expected it. Windows will warn you before it runs.")
        if picture and p.kind in PICTURE_KINDS and p.size:
            p.picture = shell_thumbnail(str(path))
        if p.picture is None and p.kind in ("Text", "File", "Document"):
            p.lines = text_head(path, max_lines)
            if p.lines is not None and p.kind == "File":
                p.kind = "Text"
    except Exception as e:  # noqa: BLE001 - a preview must never break a transfer screen
        p.error = f"No preview: {clean_text(str(e), 120)}"
    return p


# ---------------------------------------------------------------- reading files

def text_head(path: Path, max_lines: int = 40) -> list[str] | None:
    """First lines if the file is text (UTF-8/UTF-16/Latin-1), else None."""
    with open(path, "rb") as f:
        data = f.read(TEXT_SAMPLE)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    elif b"\x00" in data:
        return None
    else:
        text = data.decode("utf-8", errors="replace")
        bad = text.count("�")
        if bad:
            if bad > len(text) // 20:
                if sum(1 for b in data if b < 9 or 13 < b < 32) > len(data) // 50:
                    return None
                text = data.decode("cp1252", errors="replace")
    lines = text.lstrip("﻿").splitlines()[:max_lines]
    return [clean_text(line.expandtabs(4), 300) for line in lines]


def image_size(path: Path) -> tuple[int, int] | None:
    """Width and height from the file header (PNG, GIF, BMP, JPEG, WebP), else None."""
    with open(path, "rb") as f:
        head = f.read(32)
        if head.startswith(b"\x89PNG\r\n\x1a\n") and head[12:16] == b"IHDR":
            return struct.unpack(">II", head[16:24])
        if head[:6] in (b"GIF87a", b"GIF89a"):
            return struct.unpack("<HH", head[6:10])
        if head.startswith(b"BM") and len(head) >= 26:
            w, h = struct.unpack("<ii", head[18:26])
            return w, abs(h)
        if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
            if head[12:16] == b"VP8X":
                return (int.from_bytes(head[24:27], "little") + 1,
                        int.from_bytes(head[27:30], "little") + 1)
            return None
        if head.startswith(b"\xff\xd8"):
            return _jpeg_size(f)
    return None


def _jpeg_size(f) -> tuple[int, int] | None:
    f.seek(2)
    for _ in range(500):  # segments; a broken file must not loop forever
        b = f.read(1)
        while b == b"\xff":
            b = f.read(1)
        if not b:
            return None
        marker = b[0]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        raw = f.read(2)
        if len(raw) < 2:
            return None
        length = struct.unpack(">H", raw)[0]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD,
                      0xCE, 0xCF):
            sof = f.read(5)
            if len(sof) < 5:
                return None
            h, w = struct.unpack(">HH", sof[1:5])
            return w, h
        if length < 2:
            return None
        f.seek(length - 2, 1)
    return None


def zip_summary(path: Path, show: int = 6) -> str:
    """'zip, 12 items: a.txt, photos/b.jpg, ...' (reads the list only, extracts nothing)."""
    with open(path, "rb") as f:
        end = zipfile._EndRecData(f)  # the entry count, before the whole list is loaded
    if end and end[zipfile._ECD_ENTRIES_TOTAL] > ZIP_MAX_LIST:
        return f"zip, {end[zipfile._ECD_ENTRIES_TOTAL]:,} entries"
    with zipfile.ZipFile(path) as z:
        names = [i.filename for i in z.infolist() if not i.is_dir()]
    shown = ", ".join(clean_text(n, 60) for n in names[:show])
    more = f", … (+{len(names) - show})" if len(names) > show else ""
    return f"zip, {len(names):,} file{'' if len(names) == 1 else 's'}: {shown}{more}"


# ---------------------------------------------------------------- showing it

def blocks(picture: tuple[int, int, bytes], max_cols: int, max_rows: int) -> Text:
    """A picture drawn with '▀' characters: each character cell shows two pixels (the top
    one as text colour, the bottom one as background), so pixels come out square."""
    w, h, rgb = picture
    scale = min(max_cols / w, 2 * max_rows / h, 1.0)
    cols, rows2 = max(1, int(w * scale)), max(2, int(h * scale) // 2 * 2)

    def avg(cx: int, cy: int) -> tuple[int, int, int]:
        x0, x1 = cx * w // cols, max(cx * w // cols + 1, (cx + 1) * w // cols)
        y0, y1 = cy * h // rows2, max(cy * h // rows2 + 1, (cy + 1) * h // rows2)
        r = g = b = n = 0
        for y in range(y0, min(y1, h)):
            base = y * w * 3
            for x in range(x0, min(x1, w)):
                i = base + x * 3
                r += rgb[i]
                g += rgb[i + 1]
                b += rgb[i + 2]
                n += 1
        n = n or 1
        return r // n, g // n, b // n

    out = Text(no_wrap=True, overflow="crop")
    for cy in range(0, rows2, 2):
        for cx in range(cols):
            top, bottom = avg(cx, cy), avg(cx, cy + 1)
            out.append("▀", style=f"rgb({top[0]},{top[1]},{top[2]}) on "
                                  f"rgb({bottom[0]},{bottom[1]},{bottom[2]})")
        if cy + 2 < rows2:
            out.append("\n")
    return out


def headline(p: Preview, with_path: bool = True, place: str = "Saved at") -> Text:
    t = Text()
    t.append(clean_text(p.path.name, 200), style="bold cyan")
    t.append(f"\n{p.kind}", style="bold")
    if p.kind != "Folder":
        t.append(f" · {human_size(p.size)}")
    for d in p.details:
        t.append(f" · {d}")
    if p.modified:
        t.append(f" · {datetime.fromtimestamp(p.modified):%Y-%m-%d %H:%M}", style="dim")
    if with_path:
        t.append(f"\n{place}  ", style="dim")
        t.append(clean_text(str(p.path), 1000))
    return t


def render(p: Preview, max_cols: int = 60, max_rows: int = 20, with_path: bool = True,
           place: str = "Saved at", line_limit: int | None = None) -> RenderableType:
    parts: list[RenderableType] = [headline(p, with_path, place)]
    if p.error:
        parts.append(Text(p.error, style="yellow"))
    if p.note:
        parts.append(Text(p.note, style="bold yellow"))
    if p.picture:
        parts.append(Text(""))
        parts.append(blocks(p.picture, max_cols, max_rows))
    elif p.lines is not None:
        limit = line_limit or max_rows
        body = Text("\n".join(line[:max_cols * 2] for line in p.lines[:limit]) or "(empty)",
                    style="white on grey11", no_wrap=True, overflow="ellipsis")
        parts.append(Text(""))
        parts.append(body)
        if len(p.lines) > limit:
            parts.append(Text("…", style="dim"))
    elif not p.error and p.kind not in ("Folder", "Program"):
        parts.append(Text("No preview for this kind of file.", style="dim"))
    return Group(*parts)


# ---------------------------------------------------------------- command line

def _console(stream=None):
    from rich.console import Console
    return Console(file=stream, highlight=False, soft_wrap=False)


def summary_line(p: Preview, base: Path | None = None) -> Text:
    """'  Photo    2.1 MB  trip/IMG_0001.jpg  3024 × 4032 pixels'"""
    try:
        name = p.path.relative_to(base).as_posix() if base else p.path.name
    except ValueError:
        name = str(p.path)
    t = Text("  ")
    t.append(f"{p.kind:<9}", style="bold")
    t.append(f"{human_size(p.size):>9}  ")
    t.append(clean_text(name, 300), style="cyan")
    for d in p.details:
        t.append(f"  {d}", style="dim")
    if p.kind == "Program":
        t.append("  (program: only run it if you expected it)", style="yellow")
    return t


def print_received(files: list[Path], dest: Path, stream=None, pictures: bool = True,
                   show_up_to: int = 3) -> None:
    """After a drop: what arrived, where it is, and (for a few files) what it looks like."""
    con = _console(stream)
    if not files:
        return
    infos = [describe(f, picture=False) for f in files]
    total = sum(i.size for i in infos)
    con.print()
    head = Text(f"Received {len(files):,} file{'' if len(files) == 1 else 's'} "
                f"({human_size(total)}) into ", style="bold green")
    head.append(clean_text(str(dest), 1000), style="bold")
    con.print(head)
    for i in infos[:200]:
        con.print(summary_line(i, dest))
    if len(infos) > 200:
        con.print(Text(f"  … and {len(infos) - 200:,} more", style="dim"))
    if pictures and con.is_terminal and len(files) <= show_up_to:
        width = max(20, min(70, con.width - 4))
        for f in files:
            con.print()
            con.print(render(describe(f), width, 16, with_path=True))
    con.print()
    tip = Text("Look at a file: ", style="dim")
    tip.append(f'sdt preview "{clean_text(str(files[0]), 1000)}"')
    tip.append("   Open the folder: ", style="dim")
    tip.append(f'explorer "{clean_text(str(dest), 1000)}"')
    con.print(tip)


def cmd_preview(paths: list[Path], stream=None) -> int:
    """`sdt preview FILE...`: show files in the terminal; a folder lists what is in it."""
    con = _console(stream)
    width = max(20, min(100, con.width - 2))
    status = 0
    for path in paths:
        if not path.exists():
            con.print(Text(f"Not found: {clean_text(str(path), 1000)}", style="red"))
            status = 1
            continue
        if path.is_dir():
            files = sorted(f for f in path.rglob("*") if f.is_file())
            con.print(Text(f"{clean_text(str(path.resolve()), 1000)}  "
                           f"({len(files):,} file{'' if len(files) == 1 else 's'})", style="bold"))
            for f in files[:500]:
                con.print(summary_line(describe(f, picture=False), path))
            if len(files) > 500:
                con.print(Text(f"  … and {len(files) - 500:,} more", style="dim"))
        else:
            info = describe(path.resolve(), picture=con.is_terminal)  # no colours: no picture
            con.print(render(info, width, max(8, min(30, con.height - 8)), place="Location"))
        con.print()
    return status
