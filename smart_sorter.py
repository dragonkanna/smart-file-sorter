#!/usr/bin/env python3
"""Smart File Sorter: sort direct files of a folder into category folders.

Commands: preview (default, dry run), apply (needs plan id), undo, gui.
Standard library only, Python 3.11+.

Limits (see README): local filesystem, source and destination on the same
volume, hard links required, no support for concurrent modification by other
programs, no protection against a malicious local actor racing the tool.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path

RESERVED_DIR = ".smart_sorter"
JOURNAL_VERSION = 2
OTHER = "Other"

CATEGORIES = {
    "Images": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".tiff", ".heic"},
    "Documents": {".pdf", ".doc", ".docx", ".txt", ".rtf", ".odt", ".md", ".ppt", ".pptx"},
    "Spreadsheets": {".xls", ".xlsx", ".ods", ".csv"},
    "Audio": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a"},
    "Video": {".mp4", ".mkv", ".avi", ".mov", ".webm", ".wmv"},
    "Archives": {".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar"},
    "Code": {".py", ".js", ".ts", ".c", ".cpp", ".h", ".java", ".go", ".rs", ".html", ".css", ".json"},
}
CATEGORY_NAMES = frozenset(CATEGORIES) | {OTHER}
_EXT_MAP = {e: c for c, exts in CATEGORIES.items() for e in exts}
_BATCH_RE = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_BAD_CHARS = set('<>:"|?*/\\')
_RESERVED_DEVICES = (
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in "123456789¹²³"}
    | {f"LPT{i}" for i in "123456789¹²³"}
)
_UNSAFE_ROOT_PREFIXES = ("\\\\?\\", "\\\\.\\", "//?/", "//./")


class SorterError(Exception):
    """Any user-facing refusal."""


# ---------------------------------------------------------------- helpers
def is_link_like(st: os.stat_result) -> bool:
    """Symlink, or Windows reparse point (junction, etc.)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def is_hidden(name: str, st: os.stat_result) -> bool:
    return name.startswith(".") or bool(
        getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2))


def classify(name: str) -> str:
    return _EXT_MAP.get(os.path.splitext(name)[1].lower(), OTHER)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_identity(st: os.stat_result) -> list[int]:
    """(device, inode/file index). Fails closed if the filesystem gives none."""
    if not st.st_ino:
        raise SorterError("filesystem does not provide stable file identity; unsupported")
    return [int(st.st_dev), int(st.st_ino)]


def check_component(name, what: str = "name") -> str:
    """Strict single path component check (Windows rules applied on every OS)."""
    if not isinstance(name, str) or not name or name in (".", ".."):
        raise SorterError(f"unsafe {what} {name!r}")
    if any(c in _BAD_CHARS or ord(c) < 32 for c in name):
        raise SorterError(f"unsafe {what} {name!r}: forbidden character (path separator, colon/stream, wildcard)")
    if name[-1] in ". ":
        raise SorterError(f"unsafe {what} {name!r}: trailing dot or space")
    if name.split(".")[0].rstrip(" ").upper() in _RESERVED_DEVICES:
        raise SorterError(f"unsafe {what} {name!r}: reserved device name")
    return name


def _lstat_or_none(path):
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def validate_root(root) -> Path:
    """Root and every ancestor must be a real directory (no link/junction/reparse)."""
    raw = os.fspath(root)
    if not isinstance(raw, str) or not raw or "\0" in raw:
        raise SorterError("invalid root path")
    if raw.startswith(_UNSAFE_ROOT_PREFIXES):
        raise SorterError("device/extended-length root paths are not accepted")
    sep_fix = (lambda s: s.replace(os.altsep, os.sep)) if os.altsep else (lambda s: s)
    if os.name == "nt" and (raw.startswith(("\\\\", "//")) or os.path.abspath(raw).startswith(("\\\\", "//"))):
        raise SorterError("UNC/network paths are not supported")
    for text in (raw, os.path.abspath(raw)):
        for part in sep_fix(os.path.splitdrive(text)[1]).split(os.sep):
            if part and part not in (".", ".."):
                try:
                    check_component(part, "root path component")
                except SorterError as e:
                    raise SorterError(str(e)) from None
    p = os.path.abspath(raw)
    drive, rest = os.path.splitdrive(p)
    parts = [x for x in sep_fix(rest).split(os.sep) if x]
    if not parts:
        raise SorterError("refusing to use a drive/filesystem root")
    cur = drive + os.sep
    chain = [cur] + [None] * len(parts)
    for i, part in enumerate(parts):
        cur = os.path.join(cur, part)
        chain[i + 1] = cur
    for c in chain:
        try:
            st = os.lstat(c)
        except OSError as e:
            raise SorterError(f"cannot access {c!r}: {e}") from None
        if is_link_like(st) or not stat.S_ISDIR(st.st_mode):
            raise SorterError(f"{c!r} is a link/junction/reparse point or not a directory; refusing")
    return Path(p)


def ensure_real_dir(path: Path, create: bool = False) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise SorterError(f"missing directory {path.name}") from None
        os.mkdir(path)
        st = os.lstat(path)  # re-check after creation
    if is_link_like(st) or not stat.S_ISDIR(st.st_mode):
        raise SorterError(f"{path.name} is not a real directory; refusing")


def move_no_overwrite(src: Path, dst: Path) -> None:
    """Move via hard link + unlink only. Never overwrites, never copies.

    Raises FileExistsError if dst exists; SorterError if hard links are unsupported.
    """
    try:
        os.link(src, dst)  # atomic, fails if dst exists
    except FileExistsError:
        raise
    except OSError as e:
        raise SorterError(f"hard link not available here ({e}); copy fallback is deliberately not done") from None
    try:
        os.unlink(src)
    except OSError as e:
        try:
            os.unlink(dst)  # keep the original in place
        except OSError:
            raise SorterError(f"both {src.name} and its new name exist after failed unlink: {e}") from None
        raise


# ------------------------------------------------------------------- plan
def build_plan(root) -> tuple[Path, list[dict]]:
    root = validate_root(root)
    with os.scandir(root) as it:
        names = sorted(e.name for e in it)
    entries = []
    taken: dict[str, set[str]] = {}
    for name in names:
        st = _lstat_or_none(root / name)
        if st is None or is_link_like(st) or not stat.S_ISREG(st.st_mode) or is_hidden(name, st):
            continue
        try:
            check_component(name, "file name")
        except SorterError:
            continue  # ADS/device/trailing dot etc.: never touched
        ident = file_identity(st)
        try:
            digest = sha256_file(root / name)
        except OSError:
            continue  # unreadable/locked: leave alone
        st2 = os.lstat(root / name)
        if (st2.st_size, st2.st_mtime_ns, st2.st_ino) != (st.st_size, st.st_mtime_ns, st.st_ino):
            raise SorterError(f"{name} changed while it was being read; concurrent edits unsupported")
        cat = classify(name)
        if cat not in taken:
            used = set()
            cdir = root / cat
            if os.path.lexists(cdir):
                ensure_real_dir(cdir)
                used = {n.lower() for n in os.listdir(cdir)}
            taken[cat] = used
        stem, ext = os.path.splitext(name)
        cand, i = name, 0
        while cand.lower() in taken[cat]:
            i += 1
            cand = f"{stem} ({i}){ext}"
        taken[cat].add(cand.lower())
        entries.append({"src": name, "dst": f"{cat}/{cand}", "size": st.st_size,
                        "mtime_ns": st.st_mtime_ns, "sha256": digest,
                        "dev": ident[0], "ino": ident[1]})
    return root, entries


def plan_id(root, entries: list[dict]) -> str:
    """Bound to the root path and to every file's name, identity, size, mtime and SHA-256."""
    blob = json.dumps({"root": os.path.normcase(str(root)), "entries": entries},
                      sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()[:32]


# ---------------------------------------------------------------- journal
def _journal_checksum(j: dict) -> str:
    core = {k: j.get(k) for k in ("version", "batch", "root", "moves", "undone")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _journal_dir(root: Path, create: bool = False) -> Path:
    d = root / RESERVED_DIR
    ensure_real_dir(d, create=create)
    return d


def _fsync_dir(d: Path) -> None:
    if os.name == "nt":
        return  # directories cannot be opened for fsync on Windows
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_journal_file(d: Path, journal: dict, initial: bool) -> None:
    """Exclusive unpredictable temp file -> fsync -> publish.

    The initial journal is published with a hard link, which can never replace
    an existing file. Later updates replace our own journal atomically.
    """
    final = d / f"{journal['batch']}.json"
    tmp = d / f".tmp-{secrets.token_hex(16)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    owns_tmp = False
    try:
        fd = os.open(tmp, flags, 0o600)
        owns_tmp = True
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(journal, indent=2).encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            raise
        if initial:
            os.link(tmp, final)
        else:
            os.replace(tmp, final)
            owns_tmp = False
        _fsync_dir(d)
    except OSError as e:
        raise SorterError(f"cannot write journal (nothing was moved by this step): {e}") from None
    finally:
        if owns_tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_journal(root: Path, journal: dict, initial: bool = False) -> None:
    journal["checksum"] = _journal_checksum(journal)
    _validate_journal(root, journal, journal["batch"])  # validate before writing
    d = _journal_dir(root, create=True)
    _write_journal_file(d, journal, initial)
    back = load_journal(root, journal["batch"])  # validate what is really on disk
    if back["moves"] != journal["moves"] or back["undone"] != journal["undone"]:
        raise SorterError("journal read-back mismatch; failing closed")


def parse_rel(src, dst) -> tuple[str, str, str]:
    """Validate journal paths; return (src_name, category, dst_name)."""
    s = check_component(src, "source")
    if s.startswith("."):
        raise SorterError(f"tampered journal: hidden source {s!r}")
    if not isinstance(dst, str) or dst.count("/") != 1:
        raise SorterError(f"tampered journal: bad destination {dst!r}")
    cat, name = dst.split("/")
    if cat not in CATEGORY_NAMES:
        raise SorterError(f"tampered journal: unknown category {cat!r}")
    return s, cat, check_component(name, "destination")


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_journal(root: Path, j, batch: str) -> None:
    if not isinstance(j, dict) or j.get("version") != JOURNAL_VERSION or j.get("batch") != batch \
            or not isinstance(j.get("moves"), list):
        raise SorterError("tampered journal: bad structure")
    if not isinstance(j.get("root"), str) or os.path.normcase(j["root"]) != os.path.normcase(str(root)):
        raise SorterError("journal belongs to a different root")
    if j.get("checksum") != _journal_checksum(j):
        raise SorterError("tampered journal: checksum mismatch")
    seen_src, seen_dst = set(), set()
    for m in j["moves"]:
        if not isinstance(m, dict):
            raise SorterError("tampered journal: bad move entry")
        s, cat, d = parse_rel(m.get("src"), m.get("dst"))
        if not (_is_int(m.get("size")) and _is_int(m.get("mtime_ns")) and _is_int(m.get("dev"))
                and _is_int(m.get("ino")) and m["ino"] != 0
                and isinstance(m.get("sha256"), str) and _HEX64_RE.match(m["sha256"])):
            raise SorterError("tampered journal: bad move fields")
        ks, kd = s.lower(), f"{cat}/{d}".lower()
        if ks in seen_src or kd in seen_dst:
            raise SorterError("tampered journal: duplicate entry")
        seen_src.add(ks)
        seen_dst.add(kd)
    undone = j.get("undone")
    if not (isinstance(undone, list) and all(_is_int(i) and 0 <= i < len(j["moves"]) for i in undone)):
        raise SorterError("tampered journal: bad undone list")


def load_journal(root: Path, batch: str | None) -> dict:
    d = _journal_dir(root)
    if batch is None:
        ids = sorted(p.stem for p in d.glob("*.json") if _BATCH_RE.match(p.stem))
        pending = []
        for b in ids:
            try:
                j = load_journal(root, b)
            except SorterError:
                continue
            if len(j["undone"]) < len(j["moves"]):
                pending.append(b)
        if not pending:
            raise SorterError("no journal with moves left to undo")
        batch = pending[-1]
    if not isinstance(batch, str) or not _BATCH_RE.match(batch):
        raise SorterError("invalid batch id")
    path = d / f"{batch}.json"
    try:
        st = os.lstat(path)
        if is_link_like(st) or not stat.S_ISREG(st.st_mode):
            raise SorterError("journal is not a regular file")
        j = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SorterError(f"cannot read journal {batch}: {e}") from None
    _validate_journal(root, j, batch)
    return j


# ------------------------------------------------------------------ apply
def _verify_source(src: Path, m: dict) -> None:
    st = os.lstat(src)
    if is_link_like(st) or not stat.S_ISREG(st.st_mode):
        raise SorterError("source is not a regular file")
    if file_identity(st) != [m["dev"], m["ino"]] or st.st_size != m["size"] \
            or st.st_mtime_ns != m["mtime_ns"] or sha256_file(src) != m["sha256"]:
        raise SorterError("source changed since preview")


def apply_plan(root, confirm: str | None) -> dict:
    root, entries = build_plan(root)
    pid = plan_id(root, entries)
    if not confirm or confirm != pid:
        raise SorterError(f"plan id mismatch (current plan is {pid}); "
                          "files or root changed since preview, or confirmation missing")
    result = {"batch": None, "moved": 0, "failed": []}
    if not entries:
        return result
    batch = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    journal = {"version": JOURNAL_VERSION, "batch": batch, "root": str(root),
               "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
               "moves": [dict(e) for e in entries], "undone": []}
    # Write-ahead: every planned move (identity, hash, size, mtime) is durable
    # and validated BEFORE anything moves. Any failure here aborts untouched.
    write_journal(root, journal, initial=True)
    result["batch"] = batch
    for m in journal["moves"]:
        src_name, cat, dst_name = parse_rel(m["src"], m["dst"])
        src, dst = root / src_name, root / cat / dst_name
        try:
            validate_root(root)
            _verify_source(src, m)
            ensure_real_dir(root / cat, create=True)
            move_no_overwrite(src, dst)
            result["moved"] += 1
        except (OSError, SorterError) as ex:
            result["failed"].append((src_name, str(ex)))
    return result


# ------------------------------------------------------------------- undo
def _mismatch(path: Path, st: os.stat_result, m: dict) -> str | None:
    if is_link_like(st) or not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if st.st_ino == 0 or [int(st.st_dev), int(st.st_ino)] != [m["dev"], m["ino"]]:
        return "different file identity"
    if st.st_size != m["size"] or st.st_mtime_ns != m["mtime_ns"]:
        return "size/mtime differ"
    if sha256_file(path) != m["sha256"]:
        return "content differs"
    return None


def _undo_one(root: Path, m: dict) -> str:
    src_name, cat, dst_name = parse_rel(m["src"], m["dst"])
    src, cdir = root / src_name, root / cat
    dst = cdir / dst_name
    st_cat = _lstat_or_none(cdir)
    if st_cat is not None and (is_link_like(st_cat) or not stat.S_ISDIR(st_cat.st_mode)):
        raise SorterError(f"{cat} is not a real directory; refusing")
    st_src = _lstat_or_none(src)
    st_dst = _lstat_or_none(dst) if st_cat is not None else None
    if st_src is not None and st_dst is not None:
        raise SorterError("both original and moved paths exist (ambiguous); left untouched")
    if st_src is not None:
        why = _mismatch(src, st_src, m)
        if why:
            raise SorterError(f"original path holds a different file ({why}); left untouched")
        return "unmoved"  # never moved: nothing to do
    if st_dst is not None:
        why = _mismatch(dst, st_dst, m)
        if why:
            raise SorterError(f"moved file does not match the record ({why}); left untouched")
        move_no_overwrite(dst, src)
        return "restored"
    raise SorterError("neither original nor moved file exists; left untouched")


def undo_batch(root, batch: str | None = None) -> dict:
    root = validate_root(root)
    j = load_journal(root, batch)  # validates everything before touching files
    result = {"batch": j["batch"], "restored": 0, "unmoved": 0, "skipped": []}
    for idx in range(len(j["moves"]) - 1, -1, -1):
        if idx in j["undone"]:
            continue
        m = j["moves"][idx]
        try:
            validate_root(root)
            outcome = _undo_one(root, m)
        except (OSError, SorterError) as ex:
            result["skipped"].append((m["dst"], str(ex)))
            continue
        j["undone"].append(idx)
        try:
            write_journal(root, j)
        except SorterError as e:
            raise SorterError(f"{m['dst']} was handled ({outcome}) but the journal update failed; "
                              f"stopping. Undo can be re-run safely. ({e})") from None
        result[outcome] += 1
    return result  # category folders are intentionally never removed


# -------------------------------------------------------------------- CLI
def print_plan(root: Path, entries: list[dict], out=None) -> str:
    if out is None:
        out = sys.stdout  # resolved at call time (redirect-friendly)
    pid = plan_id(root, entries)
    print(f"Root: {root}", file=out)
    for e in entries:
        print(f"  {e['src']}  ->  {e['dst']}", file=out)
    print(f"{len(entries)} file(s) would move. Plan id: {pid}", file=out)
    return pid


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="smart_sorter", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("preview", help="dry run (default)").add_argument("root")
    a = sub.add_parser("apply", help="move files; needs --confirm PLAN_ID from preview")
    a.add_argument("root")
    a.add_argument("--confirm", metavar="PLAN_ID")
    u = sub.add_parser("undo", help="undo a batch (latest by default)")
    u.add_argument("root")
    u.add_argument("--batch")
    sub.add_parser("gui", help="small Tkinter window")
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in {"preview", "apply", "undo", "gui", "-h", "--help"}:
        argv.insert(0, "preview")
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "gui":
            return run_gui()
        if args.cmd is None:
            build_parser().print_help()
            return 2
        if args.cmd == "preview":
            root, entries = build_plan(args.root)
            pid = print_plan(root, entries)
            if entries:
                print(f"Dry run only. To apply: apply {args.root} --confirm {pid}")
            return 0
        if args.cmd == "apply":
            if not args.confirm:
                root, entries = build_plan(args.root)
                pid = print_plan(root, entries)
                print(f"Not applied. Re-run with --confirm {pid}", file=sys.stderr)
                return 2
            r = apply_plan(args.root, args.confirm)
            print(f"Moved {r['moved']} file(s). Batch: {r['batch']}")
            for n, why in r["failed"]:
                print(f"  FAILED {n}: {why}", file=sys.stderr)
            return 1 if r["failed"] else 0
        if args.cmd == "undo":
            r = undo_batch(args.root, args.batch)
            print(f"Restored {r['restored']} file(s) from batch {r['batch']} "
                  f"({r['unmoved']} had never moved).")
            for n, why in r["skipped"]:
                print(f"  SKIPPED {n}: {why}", file=sys.stderr)
            return 1 if r["skipped"] else 0
    except (SorterError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def run_gui() -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox

    win = tk.Tk()
    win.title("Smart File Sorter")
    var = tk.StringVar()
    box = tk.Text(win, width=80, height=20)
    state = {"pid": None, "root": None}

    def show(text):
        box.delete("1.0", "end")
        box.insert("end", text)

    def invalidate(*_):
        if state["pid"] is not None:
            state["pid"] = state["root"] = None
            show("Folder changed: preview again before applying.")

    var.trace_add("write", invalidate)

    def browse():
        d = filedialog.askdirectory()
        if d:
            var.set(d)

    def preview():
        try:
            root, entries = build_plan(var.get())
        except (SorterError, OSError) as e:
            state["pid"] = state["root"] = None
            return messagebox.showerror("Error", str(e))
        state["pid"], state["root"] = plan_id(root, entries), var.get()
        show("\n".join(f"{e['src']}  ->  {e['dst']}" for e in entries) + f"\n{len(entries)} file(s)")

    def apply():
        if not state["pid"]:
            return messagebox.showinfo("Preview first", "Run Preview for the current folder first.")
        if not messagebox.askyesno("Confirm", "Move the previewed files?"):
            return
        pid, root = state["pid"], state["root"]
        state["pid"] = state["root"] = None  # a plan is single use
        try:
            r = apply_plan(root, pid)
        except (SorterError, OSError) as e:
            return messagebox.showerror("Error", str(e))
        show(f"Moved {r['moved']}, failed {len(r['failed'])}, batch {r['batch']}\n" +
             "\n".join(f"{n}: {w}" for n, w in r["failed"]))

    def undo():
        if not messagebox.askyesno("Confirm undo", "Undo the latest batch in this folder?"):
            return
        try:
            r = undo_batch(var.get())
        except (SorterError, OSError) as e:
            return messagebox.showerror("Error", str(e))
        show(f"Restored {r['restored']}, never moved {r['unmoved']}, skipped {len(r['skipped'])}\n" +
             "\n".join(f"{n}: {w}" for n, w in r["skipped"]))

    top = tk.Frame(win)
    top.pack(fill="x")
    tk.Entry(top, textvariable=var, width=50).pack(side="left", fill="x", expand=True)
    for label, fn in (("Browse", browse), ("Preview", preview), ("Apply", apply), ("Undo", undo)):
        tk.Button(top, text=label, command=fn).pack(side="left")
    box.pack(fill="both", expand=True)
    win.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
