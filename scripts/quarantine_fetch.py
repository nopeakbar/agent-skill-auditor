#!/usr/bin/env python3
"""Safe quarantine fetcher for auditing untrusted Git repositories.

- Accepts HTTPS GitHub URLs by default (blocks surge.sh, shorteners, file://, ext::, ssh://, option injection).
- Clones with hooks, fsmonitor, symlinks, submodules, and LFS filters disabled and --no-checkout.
- Extracts ALL tracked blobs directly via `git ls-tree -r -z` + `git cat-file --batch` (immune to `.gitattributes` `export-ignore` / `export-subst` / smudge filters).
- Refuses destinations inside active agent skill directories.
- Never executes any code from the fetched repository.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlparse


BLOCKED_HOSTS_SUFFIXES = (
    ".surge.sh", "surge.sh",
    ".bit.ly", "bit.ly",
    ".tinyurl.com", "tinyurl.com",
    ".t.co", "t.co",
    ".is.gd", "is.gd",
    ".rb.gy", "rb.gy",
    ".cutt.ly", "cutt.ly",
    ".pastebin.com", "pastebin.com",
    ".hastebin.com", "hastebin.com",
    ".trycloudflare.com", "trycloudflare.com",
    ".ngrok.io", "ngrok.io",
    ".ngrok-free.app", "ngrok-free.app",
)

FORBIDDEN_DEST_MARKERS = (
    ".agents", ".claude", ".codex", ".cursor", ".windsurf",
    ".opencode", ".kilo", ".kilocode", ".cline", ".roo",
    ".gemini/config/skills", ".gemini/config/plugins",
    ".gemini/antigravity-cli/skills", ".openclaw/skills",
)


def validate_url(url: str, allow_any_https_git: bool) -> str:
    url = url.strip()
    if not url or url.startswith("-") or any(c in url for c in ("\n", "\r", "\x00")):
        raise ValueError("REFUSED: Invalid or unsafe URL.")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"REFUSED: Only https:// URLs are allowed (got scheme '{parsed.scheme}').")
    if parsed.username or parsed.password:
        raise ValueError("REFUSED: Embedded credentials in URL are not allowed.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("REFUSED: Missing hostname in URL.")
    try:
        ipaddress.ip_address(host)
        raise ValueError(f"REFUSED: Raw IP literal host '{host}' is not allowed.")
    except ValueError as exc:
        if str(exc).startswith("REFUSED:"):
            raise
    if any(host == s or host.endswith(s) for s in BLOCKED_HOSTS_SUFFIXES):
        raise ValueError(f"REFUSED: Host '{host}' is blocked (high-risk hosting/shortener).")
    if not allow_any_https_git and host != "github.com":
        raise ValueError(
            f"REFUSED: Host '{host}' is not github.com. Pass --allow-any-https-git only if you explicitly want to quarantine another HTTPS Git host."
        )
    if host == "github.com":
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2 or not re.fullmatch(r"[A-Za-z0-9_.-]+", parts[0]) or not re.fullmatch(r"[A-Za-z0-9_.-]+", parts[1]):
            raise ValueError("REFUSED: GitHub URL must be https://github.com/<owner>/<repo>[.git].")
    return url


def validate_dest(dest: Path) -> Path:
    resolved = dest.resolve()
    norm = resolved.as_posix().lower()
    for marker in FORBIDDEN_DEST_MARKERS:
        if f"/{marker}/" in norm or norm.endswith(f"/{marker}"):
            raise ValueError(f"REFUSED: Destination '{resolved}' is inside an active agent directory ('{marker}').")
    if resolved.exists() and any(resolved.iterdir()):
        raise ValueError(f"REFUSED: Destination '{resolved}' already exists and is not empty.")
    return resolved


def safe_extract_tar(raw_tar: bytes, out_dir: Path, max_files: int, max_total_bytes: int) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    extracted = 0
    total_bytes = 0
    skipped_special: list[str] = []

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for member in tf.getmembers():
            posix = PurePosixPath(member.name)
            if posix.is_absolute() or ".." in posix.parts:
                skipped_special.append(f"PATH_TRAVERSAL:{member.name}")
                continue
            if member.issym() or member.islnk() or member.isdev() or member.isfifo() or member.ischr() or member.isblk():
                skipped_special.append(f"SPECIAL_ENTRY:{member.name}")
                continue
            if member.isdir():
                target = (out_resolved / Path(*posix.parts)).resolve()
                target.relative_to(out_resolved)
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                skipped_special.append(f"UNKNOWN_ENTRY:{member.name}")
                continue
            extracted += 1
            if extracted > max_files:
                raise RuntimeError(f"REFUSED: Archive exceeds max file count ({max_files}).")
            total_bytes += member.size
            if total_bytes > max_total_bytes:
                raise RuntimeError(f"REFUSED: Archive exceeds max extracted size ({max_total_bytes} bytes).")
            target = (out_resolved / Path(*posix.parts)).resolve()
            target.relative_to(out_resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    return {"extracted_files": extracted, "extracted_bytes": total_bytes, "skipped_special": skipped_special}


def _validate_rel_posix_path(rel_path: str) -> PurePosixPath | None:
    if not rel_path or "\x00" in rel_path or "\\" in rel_path:
        return None
    posix = PurePosixPath(rel_path)
    if posix.is_absolute() or ".." in posix.parts or not posix.parts:
        return None
    if ":" in posix.parts[0]:
        return None
    return posix


def minimal_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    keep = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME", "USERPROFILE")
    env = {k: src[k] for k in keep if k in src}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "NUL" if os.name == "nt" else "/dev/null"
    return env


def extract_git_tree(
    repo_dir: Path,
    commit_sha: str,
    out_dir: Path,
    max_files: int,
    max_total_bytes: int,
    env: dict[str, str] | None = None,
    batch_size: int = 500,
) -> dict:
    """Extract all regular blobs from a commit tree via ls-tree -l + chunked cat-file --batch.

    Completely bypasses .gitattributes (export-ignore, export-subst, filters),
    avoids pipe deadlocks on large trees, rejects case-insensitive collisions,
    records per-file SHA-256 hashes, and never creates symlinks or submodules.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    run_env = minimal_git_env(env)

    ls = subprocess.run(
        git_hardened_prefix() + ["-C", str(repo_dir), "ls-tree", "-r", "-z", "-l", "--full-tree", commit_sha],
        capture_output=True, env=run_env, timeout=120,
    )
    if ls.returncode != 0:
        raise RuntimeError(f"ERROR: git ls-tree failed:\n{ls.stderr.decode('utf-8', errors='replace').strip()}")

    entries: list[tuple[PurePosixPath, str, int]] = []
    skipped_special: list[str] = []
    case_collisions: list[str] = []
    seen_casefolded: dict[str, str] = {}
    planned_bytes = 0

    for raw_entry in ls.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        try:
            meta_b, path_b = raw_entry.split(b"\t", 1)
            meta = meta_b.decode("ascii")
            meta_parts = meta.split()
            mode, obj_type, oid, size_str = meta_parts[0], meta_parts[1], meta_parts[2], meta_parts[3]
            rel_path = path_b.decode("utf-8", errors="surrogateescape")
        except (ValueError, IndexError):
            skipped_special.append("MALFORMED_TREE_ENTRY")
            continue
        posix = _validate_rel_posix_path(rel_path)
        if posix is None:
            skipped_special.append(f"PATH_TRAVERSAL:{rel_path}")
            continue
        if mode == "120000":
            skipped_special.append(f"SYMLINK:{rel_path}")
            continue
        if mode == "160000" or obj_type != "blob":
            skipped_special.append(f"SPECIAL_ENTRY:{mode}:{obj_type}:{rel_path}")
            continue
        if not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            skipped_special.append(f"INVALID_OID:{rel_path}")
            continue
        try:
            declared_size = int(size_str)
        except ValueError:
            skipped_special.append(f"INVALID_SIZE:{rel_path}")
            continue
        if declared_size < 0:
            skipped_special.append(f"INVALID_SIZE:{rel_path}")
            continue
        fold = posix.as_posix().casefold()
        if fold in seen_casefolded:
            msg = f"CASE_COLLISION:{seen_casefolded[fold]}|{posix.as_posix()}"
            case_collisions.append(msg)
            skipped_special.append(msg)
            continue
        seen_casefolded[fold] = posix.as_posix()
        planned_bytes += declared_size
        if planned_bytes > max_total_bytes:
            raise RuntimeError(f"REFUSED: Tree declared size exceeds max extracted size ({max_total_bytes} bytes).")
        entries.append((posix, oid, declared_size))

    if len(entries) > max_files:
        raise RuntimeError(f"REFUSED: Tree exceeds max file count ({max_files}).")

    extracted = 0
    total_bytes = 0
    file_manifest: dict[str, dict[str, object]] = {}

    for start in range(0, len(entries), batch_size):
        chunk = entries[start : start + batch_size]
        batch_input = ("\n".join(oid for _, oid, _ in chunk) + "\n").encode("ascii")
        proc = subprocess.run(
            git_hardened_prefix() + ["-C", str(repo_dir), "cat-file", "--batch"],
            input=batch_input,
            capture_output=True,
            env=run_env,
            timeout=120,
        )
        if proc.returncode != 0:
            stderr_out = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"ERROR: git cat-file failed (rc={proc.returncode}):\n{stderr_out}")

        buf = proc.stdout
        pos = 0
        for posix, expected_oid, _declared_size in chunk:
            nl = buf.find(b"\n", pos)
            if nl == -1:
                raise RuntimeError(f"ERROR: Unexpected EOF reading blob header {expected_oid}")
            header_parts = buf[pos:nl].decode("ascii").strip().split()
            pos = nl + 1
            if len(header_parts) < 3 or header_parts[0] != expected_oid or header_parts[1] != "blob":
                skipped_special.append(f"MISSING_OR_MISMATCHED_BLOB:{posix.as_posix()}")
                continue
            size = int(header_parts[2])
            if total_bytes + size > max_total_bytes:
                raise RuntimeError(f"REFUSED: Tree exceeds max extracted size ({max_total_bytes} bytes).")
            end = pos + size
            if end + 1 > len(buf) or buf[end : end + 1] != b"\n":
                raise RuntimeError(f"ERROR: Truncated blob data for {posix.as_posix()}")
            data = buf[pos:end]
            pos = end + 1

            target = (out_resolved / Path(*posix.parts)).resolve()
            target.relative_to(out_resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

            file_manifest[posix.as_posix()] = {
                "oid": expected_oid,
                "size": size,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            extracted += 1
            total_bytes += size

    return {
        "extracted_files": extracted,
        "extracted_bytes": total_bytes,
        "skipped_special": skipped_special,
        "case_collisions": case_collisions,
        "file_manifest": file_manifest,
        "extraction_method": "git-ls-tree-l+chunked-cat-file",
    }


def git_hardened_prefix() -> list[str]:
    return [
        "git",
        "-c", "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "core.symlinks=false",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "submodule.recurse=false",
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Quarantine-fetch an HTTPS Git repository safely without hooks or checkout execution.")
    parser.add_argument("url", help="HTTPS Git URL (default: github.com only).")
    parser.add_argument("--dest", help="Quarantine output directory (must be outside agent skill folders).")
    parser.add_argument("--ref", help="Optional branch/tag/commit SHA to inspect.")
    parser.add_argument("--allow-any-https-git", action="store_true", help="Allow non-github.com HTTPS Git hosts (still blocks surge.sh, shorteners, IPs).")
    parser.add_argument("--max-files", type=int, default=10000)
    parser.add_argument("--max-mb", type=int, default=100)
    parser.add_argument("--run-audit", action="store_true", help="Immediately run audit_skill.py on the extracted quarantine folder.")
    parser.add_argument("--profile", choices=("skill", "repo"), default="skill")
    args = parser.parse_args()

    try:
        url = validate_url(args.url, args.allow_any_https_git)
        if args.dest:
            quarantine_dir = validate_dest(Path(args.dest))
        else:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            quarantine_dir = validate_dest(Path(tempfile.gettempdir()) / f"skill-audit-{ts}-{secrets.token_hex(4)}")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.ref and (args.ref.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_./-]+", args.ref)):
        print("REFUSED: Invalid --ref value.", file=sys.stderr)
        return 2

    quarantine_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = quarantine_dir / "repo"
    extracted_dir = quarantine_dir / "extracted"

    cmd = git_hardened_prefix() + ["clone", "--depth", "1", "--no-checkout", "--no-tags"]
    if args.ref:
        cmd += ["--branch", args.ref]
    cmd += ["--", url, str(repo_dir)]

    env = minimal_git_env()

    clone = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env, timeout=120)
    if clone.returncode != 0:
        print(f"ERROR: git clone failed (rc={clone.returncode}):\n{clone.stderr.strip()}", file=sys.stderr)
        return 1

    rev = subprocess.run(
        git_hardened_prefix() + ["-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=30,
    )
    if rev.returncode != 0:
        print(f"ERROR: rev-parse failed:\n{rev.stderr.strip()}", file=sys.stderr)
        return 1
    commit_sha = rev.stdout.strip()

    try:
        stats = extract_git_tree(repo_dir, commit_sha, extracted_dir, args.max_files, args.max_mb * 1024 * 1024, env=env)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    provenance = {
        "url": url,
        "requested_ref": args.ref,
        "pinned_commit_sha": commit_sha,
        "fetched_utc": datetime.now(timezone.utc).isoformat(),
        "quarantine_dir": str(quarantine_dir),
        "extracted_dir": str(extracted_dir),
        **stats,
    }
    provenance_path = quarantine_dir / "provenance.json"
    provenance_path.write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    summary = {k: v for k, v in provenance.items() if k != "file_manifest"}
    summary["manifest_entries"] = len(provenance.get("file_manifest", {}))
    print(json.dumps(summary, indent=2))

    if args.run_audit:
        auditor = Path(__file__).resolve().parent / "audit_skill.py"
        audit_proc = subprocess.run(
            [
                sys.executable, "-X", "utf8", str(auditor),
                str(extracted_dir), "--profile", args.profile,
                "--provenance", str(provenance_path),
            ],
            timeout=120,
        )
        return audit_proc.returncode

    return 0


if __name__ == "__main__":
    sys.exit(main())
