#!/usr/bin/env python3
"""Build PEP 427 platform-specific binary wheels for asept from release archives."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import pathlib
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from packaging.release_assets import (
    REPO_URL,
    iter_release_binaries,
    parse_release_args,
    rewrite_readme,
)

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
        f"Home-page: {REPO_URL}\n"
        "Author: Mert Akın\n"
        "License: Apache-2.0\n"
        f"Project-URL: Homepage, {REPO_URL}\n"
        f"Project-URL: Repository, {REPO_URL}\n"
        f"Project-URL: Changelog, {REPO_URL}/blob/main/CHANGELOG.md\n"
        f"Project-URL: Issues, {REPO_URL}/issues\n"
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
    ctx = parse_release_args("Build PEP 427 binary wheels for asept.")
    specs = [(target, ext, bin_name) for target, ext, bin_name, _ in PLATFORMS]

    for idx, bin_bytes in iter_release_binaries(ctx, specs, "asept-wheel-builder"):
        _, _, bin_name, platform_tags = PLATFORMS[idx]
        whl = build_wheel(
            version=ctx.version,
            tag=ctx.tag,
            bin_name=bin_name,
            bin_bytes=bin_bytes,
            platform_tags=platform_tags,
            readme_text=ctx.readme_text,
            license_bytes=ctx.license_bytes,
            notice_bytes=ctx.notice_bytes,
            out_dir=ctx.out_dir,
        )
        print(f"Built {whl.name} ({whl.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
