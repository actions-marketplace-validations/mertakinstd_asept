#!/usr/bin/env python3
"""Build scoped npm platform packages and launcher package for @mertakin/asept."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import stat
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from packaging.release_assets import (
    REPO_URL,
    iter_release_binaries,
    parse_release_args,
    rewrite_readme,
)

SCOPE = "@mertakin"
LAUNCHER_NAME = f"{SCOPE}/asept"

# (rust_target, archive_ext, bin_name, npm_os, npm_cpu)
PLATFORMS: list[tuple[str, str, str, str, str]] = [
    ("x86_64-unknown-linux-musl", "tar.gz", "asept", "linux", "x64"),
    ("aarch64-unknown-linux-musl", "tar.gz", "asept", "linux", "arm64"),
    ("x86_64-apple-darwin", "tar.gz", "asept", "darwin", "x64"),
    ("aarch64-apple-darwin", "tar.gz", "asept", "darwin", "arm64"),
    ("x86_64-pc-windows-msvc", "zip", "asept.exe", "win32", "x64"),
]

LAUNCHER_JS = """#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

const PLATFORMS = {
  "linux-x64": ["@mertakin/asept-linux-x64", "bin/asept"],
  "linux-arm64": ["@mertakin/asept-linux-arm64", "bin/asept"],
  "darwin-x64": ["@mertakin/asept-darwin-x64", "bin/asept"],
  "darwin-arm64": ["@mertakin/asept-darwin-arm64", "bin/asept"],
  "win32-x64": ["@mertakin/asept-win32-x64", "bin/asept.exe"],
};

const key = `${process.platform}-${process.arch}`;
const entry = PLATFORMS[key];

if (!entry) {
  console.error(
    `asept: unsupported platform ${key}. Install a prebuilt binary from https://github.com/mertakinstd/asept/releases or via cargo install asept --locked.`
  );
  process.exit(2);
}

const [pkgName, binSubpath] = entry;
let binPath;
try {
  binPath = require.resolve(`${pkgName}/${binSubpath}`);
} catch {
  console.error(
    `asept: could not locate platform package ${pkgName}. Reinstall without --no-optional, or install from https://github.com/mertakinstd/asept/releases.`
  );
  process.exit(2);
}

const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: "inherit",
});

if (result.error) {
  console.error(`asept: failed to execute ${binPath}: ${result.error.message}`);
  process.exit(2);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}

process.exit(result.status ?? 2);
"""


def write_executable(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def build_platform_package(
    version: str,
    npm_os: str,
    npm_cpu: str,
    bin_name: str,
    bin_bytes: bytes,
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> pathlib.Path:
    pkg_dir = out_dir / f"asept-{npm_os}-{npm_cpu}"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True)

    pkg_name = f"{SCOPE}/asept-{npm_os}-{npm_cpu}"
    pkg_json = {
        "name": pkg_name,
        "version": version,
        "description": f"Native {npm_os}/{npm_cpu} binary for asept",
        "license": "Apache-2.0",
        "homepage": REPO_URL,
        "repository": {"type": "git", "url": f"git+{REPO_URL}.git"},
        "bugs": {"url": f"{REPO_URL}/issues"},
        "os": [npm_os],
        "cpu": [npm_cpu],
        "preferUnplugged": True,
        "files": ["bin/", "LICENSE", "NOTICE", "README.md"],
        "publishConfig": {"access": "public"},
    }
    (pkg_dir / "package.json").write_text(
        json.dumps(pkg_json, indent=2) + "\n", encoding="utf-8"
    )
    (pkg_dir / "LICENSE").write_bytes(license_bytes)
    (pkg_dir / "NOTICE").write_bytes(notice_bytes)
    (pkg_dir / "README.md").write_text(
        f"# {pkg_name}\n\nNative `{npm_os}/{npm_cpu}` binary for [`{LAUNCHER_NAME}`]({REPO_URL}).\n",
        encoding="utf-8",
    )
    write_executable(pkg_dir / "bin" / bin_name, bin_bytes)
    return pkg_dir


def build_launcher_package(
    version: str,
    tag: str,
    readme_text: str,
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> pathlib.Path:
    pkg_dir = out_dir / "asept"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True)

    optional_deps = {
        f"{SCOPE}/asept-{npm_os}-{npm_cpu}": version
        for _, _, _, npm_os, npm_cpu in PLATFORMS
    }
    pkg_json = {
        "name": LAUNCHER_NAME,
        "version": version,
        "description": "Multi-ecosystem dependency and supply-chain control plane",
        "license": "Apache-2.0",
        "homepage": REPO_URL,
        "repository": {"type": "git", "url": f"git+{REPO_URL}.git"},
        "bugs": {"url": f"{REPO_URL}/issues"},
        "keywords": ["security", "supply-chain", "osv", "dependencies", "lockfile", "cli"],
        "engines": {"node": ">=18"},
        "bin": {"asept": "bin/asept.js"},
        "files": ["bin/", "LICENSE", "NOTICE", "README.md"],
        "optionalDependencies": optional_deps,
        "publishConfig": {"access": "public"},
    }
    (pkg_dir / "package.json").write_text(
        json.dumps(pkg_json, indent=2) + "\n", encoding="utf-8"
    )
    (pkg_dir / "LICENSE").write_bytes(license_bytes)
    (pkg_dir / "NOTICE").write_bytes(notice_bytes)
    (pkg_dir / "README.md").write_text(rewrite_readme(readme_text, tag), encoding="utf-8")
    write_executable(pkg_dir / "bin" / "asept.js", LAUNCHER_JS.encode("utf-8"))
    return pkg_dir


def main() -> None:
    ctx = parse_release_args(
        "Build npm packages for @mertakin/asept.", allow_launcher_only=True
    )

    if not ctx.launcher_only:
        specs = [(target, ext, bin_name) for target, ext, bin_name, _, _ in PLATFORMS]
        for idx, bin_bytes in iter_release_binaries(ctx, specs, "asept-npm-builder"):
            _, _, bin_name, npm_os, npm_cpu = PLATFORMS[idx]
            pkg_dir = build_platform_package(
                version=ctx.version,
                npm_os=npm_os,
                npm_cpu=npm_cpu,
                bin_name=bin_name,
                bin_bytes=bin_bytes,
                license_bytes=ctx.license_bytes,
                notice_bytes=ctx.notice_bytes,
                out_dir=ctx.out_dir,
            )
            print(f"Built {pkg_dir.name} ({len(bin_bytes)} byte binary)")

    launcher_dir = build_launcher_package(
        version=ctx.version,
        tag=ctx.tag,
        readme_text=ctx.readme_text,
        license_bytes=ctx.license_bytes,
        notice_bytes=ctx.notice_bytes,
        out_dir=ctx.out_dir,
    )
    print(f"Built {launcher_dir.name} ({LAUNCHER_NAME}@{ctx.version})")


if __name__ == "__main__":
    main()
