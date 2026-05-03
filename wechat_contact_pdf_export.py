#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Export local PDF files from one WeChat contact conversation.

This script supports Weixin/WeChat 4.x encrypted db_storage databases. The
database key scanner looks for SQLCipher raw key literals in a running
Weixin.exe process and matches them to database salts. The exporter then reads
the encrypted message DBs directly with sqlcipher3, locates the target chat's
Msg_<md5(wxid)> tables, extracts PDF file-message metadata, and copies matching
local PDF files into an output folder.

No real database keys are embedded in this file.
"""

from __future__ import annotations

import argparse
import collections
import csv
import ctypes
import ctypes.wintypes
import datetime as dt
import hashlib
import html
import json
import os
import pathlib
import re
import shutil
import sys
from typing import Any, Iterable


DEFAULT_BASE = r"Z:\xwechat_files"
DEFAULT_ACCOUNT = "Teddy_Hsiung80_3bec"
DEFAULT_TARGET_WXID = "wxid_9hgyvziqrycb12"
DEFAULT_CONTACT = "lik"
DEFAULT_KEY_JSON = "all_weixin4_raw_keys.json"
DEFAULT_CACHE_JSON = ".wechat_scan_cache.json"
GENERIC_TITLES = {"合同.pdf"}


def configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")


def normalized_path_text(path: str | pathlib.Path) -> str:
    return str(pathlib.Path(path)).replace("/", "\\").lower()


def read_json(path: pathlib.Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path: pathlib.Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def chat_md5(wxid: str) -> str:
    return hashlib.md5(wxid.encode("utf-8")).hexdigest()


def path_month(path: pathlib.Path) -> str:
    for part in path.parts:
        if re.fullmatch(r"\d{4}-\d{2}", part):
            return part
    return dt.datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m")


def timestamp_to_text(ts: int | None) -> str:
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


def adjacent_months(ts: int) -> list[str]:
    value = dt.datetime.fromtimestamp(ts)
    months: list[str] = []
    for delta in (-1, 0, 1):
        year = value.year
        month = value.month + delta
        while month < 1:
            year -= 1
            month += 12
        while month > 12:
            year += 1
            month -= 12
        months.append(f"{year:04d}-{month:02d}")
    return months


def safe_output_name(contact: str, wxid: str) -> str:
    raw = f"{contact or 'contact'}_{wxid}_PDF_export_complete"
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", raw).strip(" ._") or "wechat_pdf_export"


def first_tag(text: str, tag: str) -> str:
    match = re.search(fr"<{tag}[^>]*>(.*?)</{tag}>", text, flags=re.I | re.S)
    if not match:
        return ""
    return html.unescape(match.group(1)).replace("\x00", "").strip()


def unique_dest(path: pathlib.Path) -> pathlib.Path:
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    index = 2
    while True:
        candidate = path.with_name(f"{stem}_{index}{suffix}")
        if not candidate.exists():
            return candidate
        index += 1


def quote_sql_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def require_module(name: str, install_hint: str):
    try:
        return __import__(name)
    except ImportError as exc:
        raise SystemExit(f"Missing Python module: {name}\nInstall hint: {install_hint}") from exc


# ---------------------------------------------------------------------------
# Weixin 4.x raw key scanner
# ---------------------------------------------------------------------------


PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
READABLE_PROTECTIONS = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}


class MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


KEY_LITERAL_PATTERNS = [
    re.compile(rb"x'[0-9a-fA-F]{96}'"),
    re.compile(rb"x\\'[0-9a-fA-F]{96}\\'"),
]
UTF16_KEY_LITERAL_PATTERN = re.compile(
    b"x\x00'\x00" + b"(?:[0-9a-fA-F]\x00){96}" + b"'\x00"
)


def collect_db_salts(db_root: pathlib.Path) -> dict[str, list[str]]:
    salts: dict[str, list[str]] = {}
    for db_path in db_root.rglob("*.db"):
        if db_path.name.endswith(("-wal", "-shm")):
            continue
        try:
            salt = db_path.read_bytes()[:16]
        except OSError:
            continue
        if len(salt) != 16:
            continue
        rel = str(db_path.relative_to(db_root)).replace("\\", "/")
        salts.setdefault(salt.hex(), []).append(rel)
    return salts


def extract_raw_key_literals(data: bytes) -> Iterable[str]:
    for pattern in KEY_LITERAL_PATTERNS:
        for match in pattern.finditer(data):
            hex_match = re.search(rb"[0-9a-fA-F]{96}", match.group())
            if hex_match:
                yield hex_match.group().decode("ascii").lower()
    for match in UTF16_KEY_LITERAL_PATTERN.finditer(data):
        text = match.group().decode("utf-16le", errors="ignore")
        hex_match = re.search(r"[0-9a-fA-F]{96}", text)
        if hex_match:
            yield hex_match.group().lower()


def scan_process_for_raw_keys(pid: int, max_region_mb: int) -> list[tuple[str, int]]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel32.OpenProcess
    open_process.restype = ctypes.wintypes.HANDLE
    read_process_memory = kernel32.ReadProcessMemory
    virtual_query_ex = kernel32.VirtualQueryEx
    virtual_query_ex.restype = ctypes.c_size_t
    close_handle = kernel32.CloseHandle

    handle = open_process(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        print(f"[-] OpenProcess failed for pid={pid}, error={ctypes.get_last_error()}")
        return []

    found: list[tuple[str, int]] = []
    seen: set[str] = set()
    address = 0x10000
    max_address = 0x7FFFFFFFFFFF
    max_region_size = max_region_mb * 1024 * 1024
    regions = 0
    total_read = 0

    while address < max_address:
        mbi = MemoryBasicInformation()
        if virtual_query_ex(
            handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
        ) == 0:
            break

        base = ctypes.cast(mbi.BaseAddress, ctypes.c_void_p).value or address
        size = int(mbi.RegionSize)
        protect = mbi.Protect & 0xFF

        if (
            mbi.State == MEM_COMMIT
            and protect in READABLE_PROTECTIONS
            and 4096 <= size <= max_region_size
        ):
            try:
                buffer = ctypes.create_string_buffer(size)
                bytes_read = ctypes.c_size_t()
                ok = read_process_memory(
                    handle,
                    ctypes.c_void_p(base),
                    buffer,
                    size,
                    ctypes.byref(bytes_read),
                )
                if ok:
                    blob = buffer.raw[: bytes_read.value]
                    total_read += bytes_read.value
                    for raw_key in extract_raw_key_literals(blob):
                        if raw_key not in seen:
                            seen.add(raw_key)
                            found.append((raw_key, base))
            except Exception:
                pass
            regions += 1

        address = base + size

    close_handle(handle)
    print(
        f"[+] pid={pid}: regions={regions}, read={total_read / 1024 / 1024:.1f}MB, "
        f"raw_key_literals={len(found)}"
    )
    return found


def scan_keys(args: argparse.Namespace) -> None:
    psutil = require_module(
        "psutil",
        r'& "C:\Program Files\Python310\python.exe" -m pip install psutil',
    )

    base = pathlib.Path(args.base)
    db_roots = [base / account / "db_storage" for account in args.accounts]
    db_salts_by_root = {
        str(root): collect_db_salts(root) for root in db_roots if root.exists()
    }
    all_salts = {salt for mapping in db_salts_by_root.values() for salt in mapping}

    print("[+] database roots:")
    for root, salt_map in db_salts_by_root.items():
        print(f"    {root}: {sum(len(v) for v in salt_map.values())} db files")
    print(f"[+] unique salts: {len(all_salts)}")

    results: dict[str, dict[str, str]] = {}
    processes = [
        proc
        for proc in psutil.process_iter(["pid", "name"])
        if (proc.info.get("name") or "").lower() == args.process_name.lower()
    ]
    if not processes:
        raise SystemExit(f"No running process named {args.process_name!r} was found.")

    for proc in processes:
        pid = int(proc.info["pid"])
        candidates = scan_process_for_raw_keys(pid, args.max_region_mb)
        matched = 0
        for raw_key, location in candidates:
            salt = raw_key[-32:]
            if salt not in all_salts:
                continue
            matched += 1
            for root, salts in db_salts_by_root.items():
                for rel in salts.get(salt, []):
                    results.setdefault(root, {})[rel] = raw_key
                    print(f"  [match] pid={pid} {rel} salt={salt} loc={location:#x}")
        print(f"[+] pid={pid}: salt matches={matched}")

    output = pathlib.Path(args.output)
    if not output.is_absolute():
        output = base / output
    write_json(output, results)
    print(f"[+] saved key map: {output}")
    print(f"[+] matched databases: {sum(len(v) for v in results.values())}")


# ---------------------------------------------------------------------------
# Encrypted database reader and PDF exporter
# ---------------------------------------------------------------------------


def load_keys_for_root(key_json: pathlib.Path, db_root: pathlib.Path) -> dict[str, str]:
    data = read_json(key_json)
    target = normalized_path_text(db_root)
    for root_text, keys in data.items():
        if normalized_path_text(root_text) == target:
            return keys
    available = "\n".join(f"  - {root}" for root in data)
    raise SystemExit(f"No keys for db root: {db_root}\nAvailable roots:\n{available}")


def open_encrypted_db(db_path: pathlib.Path, raw_key: str):
    sqlcipher3 = require_module(
        "sqlcipher3",
        r'& "C:\Program Files\Python310\python.exe" -m pip install sqlcipher3-binary',
    )
    con = sqlcipher3.connect(str(db_path))
    cur = con.cursor()
    cur.execute(f"PRAGMA key = \"x'{raw_key}'\"")
    cur.execute("PRAGMA cipher_page_size = 4096")
    cur.execute("PRAGMA kdf_iter = 256000")
    cur.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512")
    cur.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512")
    return con


def make_zstd_text_decoder():
    zstandard = require_module(
        "zstandard",
        r'& "C:\Program Files\Python310\python.exe" -m pip install zstandard',
    )
    dctx = zstandard.ZstdDecompressor()

    def to_text(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        if isinstance(value, memoryview):
            value = value.tobytes()
        if isinstance(value, bytes):
            raw = value
            if raw.startswith(b"\x28\xb5\x2f\xfd"):
                try:
                    raw = dctx.decompress(raw, max_output_size=30_000_000)
                except Exception:
                    try:
                        with dctx.stream_reader(raw) as reader:
                            raw = reader.read(30_000_000)
                    except Exception:
                        pass
            for encoding in ("utf-8", "gb18030", "utf-16le", "latin1"):
                try:
                    return raw.decode(encoding)
                except Exception:
                    continue
            return raw.decode("utf-8", errors="ignore")
        return str(value)

    return to_text


def extract_pdf_file_messages(
    db_root: pathlib.Path,
    keys: dict[str, str],
    target_wxid: str,
) -> list[dict[str, Any]]:
    to_text = make_zstd_text_decoder()
    target_hash = chat_md5(target_wxid)
    table = f"Msg_{target_hash}"
    file_messages: list[dict[str, Any]] = []

    for index in range(10):
        rel = f"message/message_{index}.db"
        if rel not in keys:
            continue
        con = open_encrypted_db(db_root / rel, keys[rel])
        cur = con.cursor()
        try:
            rows = cur.execute(
                "select local_id, server_id, local_type, create_time, "
                f"message_content, compress_content from {quote_sql_identifier(table)}"
            ).fetchall()
        except Exception:
            con.close()
            continue

        for local_id, server_id, local_type, create_time, message_content, compress_content in rows:
            text = "\n".join([to_text(message_content), to_text(compress_content)])
            if ".pdf" not in text.lower():
                continue
            title = first_tag(text, "title")
            message_type = first_tag(text, "type")
            fileext = first_tag(text, "fileext").lower()
            if message_type == "6" and (title.lower().endswith(".pdf") or fileext == "pdf"):
                file_messages.append(
                    {
                        "create_time": int(create_time or 0),
                        "title": title,
                        "db": rel,
                        "local_id": local_id,
                        "server_id": server_id,
                        "local_type": local_type,
                    }
                )
        con.close()

    return file_messages


def index_pdf_paths(paths: Iterable[pathlib.Path]) -> tuple[dict[tuple[str, str], list[pathlib.Path]], dict[str, list[pathlib.Path]]]:
    by_month_name: dict[tuple[str, str], list[pathlib.Path]] = collections.defaultdict(list)
    by_name: dict[str, list[pathlib.Path]] = collections.defaultdict(list)
    for path in paths:
        by_month_name[(path_month(path), path.name)].append(path)
        by_name[path.name].append(path)
    return by_month_name, by_name


def add_source(
    sources: dict[str, dict[str, Any]],
    kind: str,
    path: pathlib.Path,
    ref: dict[str, Any] | None = None,
) -> None:
    key = normalized_path_text(path)
    item = sources.setdefault(key, {"kind": kind, "path": path, "refs": []})
    if ref:
        item["refs"].append(ref)


def add_account_sources(
    sources: dict[str, dict[str, Any]],
    account_dir: pathlib.Path,
    target_hash: str,
    file_messages: list[dict[str, Any]],
) -> None:
    attach_dir = account_dir / "msg" / "attach" / target_hash
    if attach_dir.exists():
        for path in attach_dir.rglob("*.pdf"):
            add_source(sources, "attach", path)

    msg_file_dir = account_dir / "msg" / "file"
    if not msg_file_dir.exists():
        return

    by_month_name, by_name = index_pdf_paths(msg_file_dir.rglob("*.pdf"))
    for ref in file_messages:
        title = ref["title"]
        if not title.lower().endswith(".pdf"):
            continue
        matched = False
        for month in adjacent_months(ref["create_time"]):
            for path in by_month_name.get((month, title), []):
                add_source(sources, "msg_file", path, ref)
                matched = True
        if not matched and title not in GENERIC_TITLES:
            candidates = by_name.get(title, [])
            if len(candidates) <= 3:
                for path in candidates:
                    add_source(sources, "msg_file_fallback", path, ref)


def add_scan_cache_sources(
    sources: dict[str, dict[str, Any]],
    cache_json: pathlib.Path,
    file_messages: list[dict[str, Any]],
) -> None:
    if not cache_json.exists():
        return
    cache = read_json(cache_json).get("files", [])
    by_month_name: dict[tuple[str, str], list[pathlib.Path]] = collections.defaultdict(list)
    by_name: dict[str, list[pathlib.Path]] = collections.defaultdict(list)

    for item in cache:
        if (item.get("ext") or "").lower() != ".pdf":
            continue
        if not item.get("path") or not item.get("name"):
            continue
        path = pathlib.Path(str(item["path"]).replace("/", "\\"))
        by_month_name[(item.get("month") or "", item["name"])].append(path)
        by_name[item["name"]].append(path)

    for ref in file_messages:
        title = ref["title"]
        matched: list[pathlib.Path] = []
        for month in adjacent_months(ref["create_time"]):
            matched.extend(by_month_name.get((month, title), []))
        if not matched and title not in GENERIC_TITLES and len(by_name.get(title, [])) <= 3:
            matched.extend(by_name.get(title, []))
        for path in matched:
            add_source(sources, "scan_cache_match", path, ref)


def verified_pdf_sources(sources: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    verified: list[dict[str, Any]] = []
    skipped: list[tuple[str, str]] = []
    for item in sources.values():
        path = item["path"]
        try:
            with path.open("rb") as f:
                signature = f.read(5)
            if signature.startswith(b"%PDF"):
                verified.append(item)
            else:
                skipped.append((str(path), signature.hex()))
        except Exception as exc:
            skipped.append((str(path), str(exc)))
    return verified, skipped


def reset_output(out_dir: pathlib.Path, base: pathlib.Path) -> None:
    out_resolved = out_dir.resolve()
    base_resolved = base.resolve()
    if not normalized_path_text(out_resolved).startswith(normalized_path_text(base_resolved)):
        raise SystemExit(f"Refusing to reset output outside base dir: {out_dir}")
    shutil.rmtree(out_dir / "pdf_files", ignore_errors=True)
    for name in ("manifest.csv", "missing_pdf_messages.csv", "summary.json"):
        try:
            (out_dir / name).unlink()
        except FileNotFoundError:
            pass


def copy_and_manifest(
    verified: list[dict[str, Any]],
    out_dir: pathlib.Path,
    base: pathlib.Path,
    contact: str,
    target_wxid: str,
    target_hash: str,
    overwrite: bool,
) -> list[dict[str, Any]]:
    if overwrite:
        reset_output(out_dir, base)
    pdf_dir = out_dir / "pdf_files"
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_dir.mkdir(parents=True, exist_ok=True)

    manifest: list[dict[str, Any]] = []
    ordered = sorted(
        verified,
        key=lambda item: (
            path_month(item["path"]),
            item["path"].name.lower(),
            normalized_path_text(item["path"]),
        ),
    )
    for index, item in enumerate(ordered, 1):
        src = item["path"]
        month = path_month(src)
        dest_dir = pdf_dir / month
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = unique_dest(dest_dir / src.name)
        shutil.copy2(src, dest)
        refs = item["refs"]
        first = refs[0] if refs else {}
        manifest.append(
            {
                "index": index,
                "contact": contact,
                "wechat_id": target_wxid,
                "chat_md5": target_hash,
                "month": month,
                "file_name": src.name,
                "export_path": str(dest),
                "source_type": item["kind"],
                "source_path": str(src),
                "size_bytes": src.stat().st_size,
                "modified_time": dt.datetime.fromtimestamp(src.stat().st_mtime).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "linked_message_count": len(refs),
                "first_message_time": timestamp_to_text(first.get("create_time")),
                "first_message_db": first.get("db", ""),
                "first_local_id": first.get("local_id", ""),
                "first_server_id": first.get("server_id", ""),
            }
        )

    if manifest:
        with (out_dir / "manifest.csv").open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(manifest[0].keys()))
            writer.writeheader()
            writer.writerows(manifest)
    return manifest


def build_missing_rows(
    file_messages: list[dict[str, Any]],
    verified: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    found_by_month_name: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    found_by_name: collections.Counter[str] = collections.Counter()
    for item in verified:
        path = item["path"]
        found_by_month_name[(path_month(path), path.name)].add(normalized_path_text(path))
        found_by_name[path.name] += 1

    missing: list[dict[str, Any]] = []
    for ref in file_messages:
        title = ref["title"]
        found = False
        for month in adjacent_months(ref["create_time"]):
            if found_by_month_name.get((month, title)):
                found = True
                break
        if not found and title not in GENERIC_TITLES and 0 < found_by_name[title] <= 3:
            found = True
        if not found:
            missing.append(
                {
                    "message_time": timestamp_to_text(ref["create_time"]),
                    "file_name": title,
                    "message_db": ref["db"],
                    "local_id": ref["local_id"],
                    "server_id": ref["server_id"],
                }
            )
    return missing


def write_missing(out_dir: pathlib.Path, missing: list[dict[str, Any]]) -> None:
    fields = ["message_time", "file_name", "message_db", "local_id", "server_id"]
    with (out_dir / "missing_pdf_messages.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(missing)


def export_pdfs(args: argparse.Namespace) -> None:
    base = pathlib.Path(args.base)
    account_dir = base / args.account
    db_root = account_dir / "db_storage"
    key_json = pathlib.Path(args.key_json)
    if not key_json.is_absolute():
        key_json = base / key_json
    cache_json = pathlib.Path(args.cache_json)
    if not cache_json.is_absolute():
        cache_json = base / cache_json

    out_dir = pathlib.Path(args.output) if args.output else base / safe_output_name(args.contact, args.target_wxid)
    if not out_dir.is_absolute():
        out_dir = base / out_dir

    target_hash = chat_md5(args.target_wxid)
    keys = load_keys_for_root(key_json, db_root)
    file_messages = extract_pdf_file_messages(db_root, keys, args.target_wxid)

    sources: dict[str, dict[str, Any]] = {}
    add_account_sources(sources, account_dir, target_hash, file_messages)
    if not args.no_cache:
        add_scan_cache_sources(sources, cache_json, file_messages)

    verified, skipped = verified_pdf_sources(sources)
    manifest = copy_and_manifest(
        verified,
        out_dir,
        base,
        args.contact,
        args.target_wxid,
        target_hash,
        args.overwrite,
    )
    missing = build_missing_rows(file_messages, verified)
    write_missing(out_dir, missing)

    summary = {
        "output": str(out_dir),
        "exported_pdf_count": len(manifest),
        "file_message_pdf_rows": len(file_messages),
        "unique_file_message_titles": len({item["title"] for item in file_messages}),
        "source_kinds": dict(collections.Counter(row["source_type"] for row in manifest)),
        "skipped_non_pdf": len(skipped),
        "missing_message_rows": len(missing),
        "manifest": str(out_dir / "manifest.csv"),
        "missing_manifest": str(out_dir / "missing_pdf_messages.csv"),
    }
    write_json(out_dir / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def verify_export(args: argparse.Namespace) -> None:
    out_dir = pathlib.Path(args.output)
    pdf_dir = out_dir / "pdf_files"
    manifest_path = out_dir / "manifest.csv"
    pdfs = list(pdf_dir.rglob("*.pdf"))
    manifest_count = 0
    if manifest_path.exists():
        with manifest_path.open("r", encoding="utf-8-sig", newline="") as f:
            manifest_count = sum(1 for _ in csv.DictReader(f))

    bad: list[str] = []
    for path in pdfs:
        try:
            with path.open("rb") as f:
                signature = f.read(5)
            if not signature.startswith(b"%PDF"):
                bad.append(str(path))
        except Exception as exc:
            bad.append(f"{path}: {exc}")

    print(
        json.dumps(
            {
                "pdf_file_count": len(pdfs),
                "manifest_count": manifest_count,
                "bad_pdf_signature_count": len(bad),
                "bad_samples": bad[:10],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan Weixin 4.x DB raw keys and export one contact's local PDF files."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan-keys", help="Scan running Weixin.exe memory for DB raw keys.")
    scan.add_argument("--base", default=DEFAULT_BASE)
    scan.add_argument("--accounts", nargs="+", default=[DEFAULT_ACCOUNT])
    scan.add_argument("--output", default=DEFAULT_KEY_JSON)
    scan.add_argument("--process-name", default="Weixin.exe")
    scan.add_argument("--max-region-mb", type=int, default=64)
    scan.set_defaults(func=scan_keys)

    export = sub.add_parser("export", help="Export PDFs for one contact from encrypted DBs.")
    export.add_argument("--base", default=DEFAULT_BASE)
    export.add_argument("--account", default=DEFAULT_ACCOUNT)
    export.add_argument("--target-wxid", default=DEFAULT_TARGET_WXID)
    export.add_argument("--contact", default=DEFAULT_CONTACT)
    export.add_argument("--key-json", default=DEFAULT_KEY_JSON)
    export.add_argument("--cache-json", default=DEFAULT_CACHE_JSON)
    export.add_argument("--output", default="")
    export.add_argument("--no-cache", action="store_true", help="Do not use .wechat_scan_cache.json.")
    export.add_argument("--overwrite", action="store_true", help="Replace pdf_files and CSVs in output.")
    export.set_defaults(func=export_pdfs)

    verify = sub.add_parser("verify", help="Count exported PDFs and verify PDF file signatures.")
    verify.add_argument("--output", required=True)
    verify.set_defaults(func=verify_export)

    return parser


def main() -> None:
    configure_stdout()
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
