"""Shared release-archive download, verification, extraction, and CLI helpers."""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

REPO_URL = "https://github.com/mertakinstd/asept"


@dataclass(frozen=True)
class ReleaseContext:
    version: str
    tag: str
    readme_text: str
    license_bytes: bytes
    notice_bytes: bytes
    dist_dir: pathlib.Path | None
    download: bool
    out_dir: pathlib.Path
    launcher_only: bool


def parse_release_args(description: str, *, allow_launcher_only: bool = False) -> ReleaseContext:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--version", required=True, help="Package version (e.g. 0.1.0)")
    parser.add_argument("--dist-dir", type=pathlib.Path, help="Directory with release archives")
    parser.add_argument(
        "--download", action="store_true", help="Download SHA-256 verified release archives"
    )
    if allow_launcher_only:
        parser.add_argument(
            "--launcher-only",
            action="store_true",
            help="Build only the @mertakin/asept launcher package",
        )
    parser.add_argument("--out-dir", type=pathlib.Path, required=True, help="Output directory")
    args = parser.parse_args()

    version = args.version.lstrip("v")
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    return ReleaseContext(
        version=version,
        tag=f"v{version}",
        readme_text=(repo_root / "README.md").read_text(encoding="utf-8"),
        license_bytes=(repo_root / "LICENSE").read_bytes(),
        notice_bytes=(repo_root / "NOTICE").read_bytes(),
        dist_dir=args.dist_dir,
        download=args.download,
        out_dir=args.out_dir,
        launcher_only=getattr(args, "launcher_only", False),
    )


def rewrite_readme(readme_text: str, tag: str) -> str:
    text = re.sub(
        r'(src|srcset)="(docs/assets/[^"]+)"',
        rf'\1="https://raw.githubusercontent.com/mertakinstd/asept/{tag}/\2"',
        readme_text,
    )
    for rel in (
        "docs/architecture.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "LICENSE",
        "NOTICE",
    ):
        text = text.replace(f"]({rel}", f"]({REPO_URL}/blob/{tag}/{rel}")
        text = text.replace(f'href="{rel}"', f'href="{REPO_URL}/blob/{tag}/{rel}"')
    return text


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_verified_archives(
    tag: str,
    dest_dir: pathlib.Path,
    archives: Sequence[tuple[str, str]],
    user_agent: str,
) -> None:
    if not re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?$", tag):
        raise SystemExit(f"Invalid release tag: {tag!r}")
    base_url = f"{REPO_URL}/releases/download/{tag}"

    def fetch(name: str) -> pathlib.Path:
        out = dest_dir / name
        req = urllib.request.Request(f"{base_url}/{name}", headers={"User-Agent": user_agent})
        with urllib.request.urlopen(req, timeout=60) as resp, open(out, "wb") as f:
            shutil.copyfileobj(resp, f)
        return out

    sums_path = fetch("SHA256SUMS")
    expected: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, fname = line.split(maxsplit=1)
            expected[fname.lstrip("*")] = digest

    for target, ext in archives:
        fname = f"asept-{tag}-{target}.{ext}"
        path = fetch(fname)
        got = sha256_file(path)
        exp = expected.get(fname)
        if not exp or got != exp:
            raise SystemExit(f"SHA-256 mismatch for {fname}: expected {exp}, got {got}")


def extract_binary(archive: pathlib.Path, ext: str, member: str) -> bytes:
    if ext == "tar.gz":
        with tarfile.open(archive, "r:gz") as tf:
            extracted = tf.extractfile(member)
            if extracted is None:
                raise SystemExit(f"Missing member {member} in {archive}")
            return extracted.read()
    with zipfile.ZipFile(archive, "r") as zf:
        return zf.read(member)


def iter_release_binaries(
    ctx: ReleaseContext,
    specs: Sequence[tuple[str, str, str]],
    user_agent: str,
) -> Iterator[tuple[int, bytes]]:
    with tempfile.TemporaryDirectory(prefix="asept-dist-") as td:
        if ctx.download:
            src_dir = pathlib.Path(td)
            download_verified_archives(
                ctx.tag, src_dir, [(target, ext) for target, ext, _ in specs], user_agent
            )
        elif ctx.dist_dir is not None:
            src_dir = ctx.dist_dir
        else:
            raise SystemExit("Pass either --dist-dir or --download")

        for idx, (target, ext, bin_name) in enumerate(specs):
            archive = src_dir / f"asept-{ctx.tag}-{target}.{ext}"
            if not archive.is_file():
                raise SystemExit(f"Missing release archive: {archive}")
            yield idx, extract_binary(archive, ext, f"asept-{ctx.tag}-{target}/{bin_name}")
