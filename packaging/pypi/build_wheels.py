#!/usr/bin/env python3
"""Build PEP 427 platform-specific binary wheels for asept from release archives."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import pathlib
import re
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile

PLATFORMS: list[tuple[str, str, str, list[str]]] = [
    (
        "x86_64-unknown-linux-musl",
        "tar.gz",
        "asept",
        ["manylinux_2_17_x86_64", "manylinux2014_x86_64", "musllinux_1_1_x86_64"],
    ),
    (
        "aarch64-unknown-linux-musl",
        "tar.gz",
        "asept",
        ["manylinux_2_17_aarch64", "manylinux2014_aarch64", "musllinux_1_1_aarch64"],
    ),
    (
        "aarch64-apple-darwin",
        "tar.gz",
        "asept",
        ["macosx_11_0_arm64"],
    ),
    (
        "x86_64-apple-darwin",
        "tar.gz",
        "asept",
        ["macosx_10_12_x86_64"],
    ),
    (
        "x86_64-pc-windows-msvc",
        "zip",
        "asept.exe",
        ["win_amd64"],
    ),
]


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
        text = text.replace(f"]({rel}", f"](https://github.com/mertakinstd/asept/blob/{tag}/{rel}")
        text = text.replace(
            f'href="{rel}"', f'href="https://github.com/mertakinstd/asept/blob/{tag}/{rel}"'
        )
    return text


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_verified_archives(tag: str, dest_dir: pathlib.Path) -> None:
    if not re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?$", tag):
        raise SystemExit(f"Invalid release tag: {tag!r}")
    base_url = f"https://github.com/mertakinstd/asept/releases/download/{tag}"

    def fetch(name: str) -> pathlib.Path:
        out = dest_dir / name
        req = urllib.request.Request(
            f"{base_url}/{name}", headers={"User-Agent": "asept-wheel-builder"}
        )
        with urllib.request.urlopen(req, timeout=60) as resp, open(out, "wb") as f:
            shutil.copyfileobj(resp, f)
        return out

    sums_path = fetch("SHA256SUMS")
    expected: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, fname = line.split(maxsplit=1)
            expected[fname.lstrip("*")] = digest

    for target, ext, _, _ in PLATFORMS:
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


def build_wheel(
    version: str,
    tag: str,
    bin_name: str,
    bin_bytes: bytes,
    platform_tags: list[str],
    readme_text: str,
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> pathlib.Path:
    dist_info = f"asept-{version}.dist-info"
    data_scripts = f"asept-{version}.data/scripts/{bin_name}"
    compressed_tag = ".".join(platform_tags)
    wheel_path = out_dir / f"asept-{version}-py3-none-{compressed_tag}.whl"

    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: asept\n"
        f"Version: {version}\n"
        "Summary: Multi-ecosystem dependency and supply-chain control plane\n"
        "Home-page: https://github.com/mertakinstd/asept\n"
        "Author: Mert Akın\n"
        "License: Apache-2.0\n"
        "Project-URL: Homepage, https://github.com/mertakinstd/asept\n"
        "Project-URL: Repository, https://github.com/mertakinstd/asept\n"
        "Project-URL: Changelog, https://github.com/mertakinstd/asept/blob/main/CHANGELOG.md\n"
        "Project-URL: Issues, https://github.com/mertakinstd/asept/issues\n"
        "Keywords: security,supply-chain,osv,dependencies,lockfile,cli\n"
        "Classifier: Development Status :: 4 - Beta\n"
        "Classifier: Environment :: Console\n"
        "Classifier: Intended Audience :: Developers\n"
        "Classifier: License :: OSI Approved :: Apache Software License\n"
        "Classifier: Operating System :: MacOS\n"
        "Classifier: Operating System :: Microsoft :: Windows\n"
        "Classifier: Operating System :: POSIX :: Linux\n"
        "Classifier: Topic :: Security\n"
        "Classifier: Topic :: Software Development :: Quality Assurance\n"
        "Requires-Python: >=3.8\n"
        "Description-Content-Type: text/markdown\n"
        "\n"
        f"{rewrite_readme(readme_text, tag)}"
    ).encode("utf-8")

    wheel_meta_lines = [
        "Wheel-Version: 1.0",
        "Generator: asept-packaging",
        "Root-Is-Purelib: false",
    ] + [f"Tag: py3-none-{pt}" for pt in platform_tags]
    wheel_meta = ("\n".join(wheel_meta_lines) + "\n").encode("utf-8")

    records: list[tuple[str, str, str]] = []

    def add_entry(zf: zipfile.ZipFile, arcname: str, payload: bytes, executable: bool = False) -> None:
        info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        mode = 0o100755 if executable else 0o100644
        info.external_attr = mode << 16
        zf.writestr(info, payload)
        digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
        records.append((arcname, f"sha256={digest}", str(len(payload))))

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_entry(zf, data_scripts, bin_bytes, executable=True)
        add_entry(zf, f"{dist_info}/METADATA", metadata)
        add_entry(zf, f"{dist_info}/WHEEL", wheel_meta)
        add_entry(zf, f"{dist_info}/LICENSE", license_bytes)
        add_entry(zf, f"{dist_info}/NOTICE", notice_bytes)

        record_buf = io.StringIO()
        writer = csv.writer(record_buf, lineterminator="\n")
        for row in records:
            writer.writerow(row)
        writer.writerow((f"{dist_info}/RECORD", "", ""))
        info = zipfile.ZipInfo(f"{dist_info}/RECORD", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o100644 << 16
        zf.writestr(info, record_buf.getvalue().encode("utf-8"))

    return wheel_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build PEP 427 binary wheels for asept.")
    parser.add_argument("--version", required=True, help="Package version (e.g. 0.1.0)")
    parser.add_argument("--dist-dir", type=pathlib.Path, help="Directory with release archives")
    parser.add_argument("--download", action="store_true", help="Download SHA-256 verified release archives")
    parser.add_argument("--out-dir", type=pathlib.Path, required=True, help="Output directory for wheels")
    args = parser.parse_args()

    version = args.version.lstrip("v")
    tag = f"v{version}"
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
    license_bytes = (repo_root / "LICENSE").read_bytes()
    notice_bytes = (repo_root / "NOTICE").read_bytes()

    args.out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="asept-wheels-") as td:
        if args.download:
            src_dir = pathlib.Path(td)
            download_verified_archives(tag, src_dir)
        elif args.dist_dir is not None:
            src_dir = args.dist_dir
        else:
            raise SystemExit("Pass either --dist-dir or --download")

        for target, ext, bin_name, platform_tags in PLATFORMS:
            archive = src_dir / f"asept-{tag}-{target}.{ext}"
            if not archive.is_file():
                raise SystemExit(f"Missing release archive: {archive}")
            member = f"asept-{tag}-{target}/{bin_name}"
            bin_bytes = extract_binary(archive, ext, member)
            whl = build_wheel(
                version=version,
                tag=tag,
                bin_name=bin_name,
                bin_bytes=bin_bytes,
                platform_tags=platform_tags,
                readme_text=readme_text,
                license_bytes=license_bytes,
                notice_bytes=notice_bytes,
                out_dir=args.out_dir,
            )
            print(f"Built {whl.name} ({whl.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
