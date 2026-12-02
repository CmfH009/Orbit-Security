#!/usr/bin/env python3
"""Deterministic packager and validator for the Orbit Security MainWP connector."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PLUGIN_DIR = REPO_ROOT / "integrations" / "mainwp-orbit-security"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "dist"
PLUGIN_SLUG = "orbit-security-mainwp"
REQUIRED_FILES = (
    "orbit-security-mainwp.php",
    "readme.txt",
    "README.md",
    "index.php",
    "uninstall.php",
)
DETERMINISTIC_ZIP_TIME = (2026, 12, 2, 0, 0, 0)
BANNED_PHP_CALLS = ("eval(", "shell_exec(", "system(", "passthru(", "exec(")


def extract_versions(plugin_dir: Path, pyproject_path: Path) -> tuple[str, str, str]:
    """Return (pyproject_version, php_version, readme_stable_tag)."""
    pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    pyproject_ver = str(pyproject["project"]["version"]).strip()

    php_src = (plugin_dir / "orbit-security-mainwp.php").read_text(encoding="utf-8")
    php_match = re.search(r"^\s*\*\s*Version:\s*([^\s]+)", php_src, re.MULTILINE)
    if not php_match:
        raise ValueError("Missing Version header in orbit-security-mainwp.php")

    readme_src = (plugin_dir / "readme.txt").read_text(encoding="utf-8")
    readme_match = re.search(r"^Stable tag:\s*([^\s]+)", readme_src, re.MULTILINE)
    if not readme_match:
        raise ValueError("Missing Stable tag header in readme.txt")

    return pyproject_ver, php_match.group(1).strip(), readme_match.group(1).strip()


def validate_plugin_dir(plugin_dir: Path, pyproject_path: Path) -> str:
    """Validate required files, security invariants, and version parity. Returns version."""
    for rel in REQUIRED_FILES:
        if not (plugin_dir / rel).is_file():
            raise FileNotFoundError(f"Missing required MainWP plugin file: {plugin_dir / rel}")

    php_src = (plugin_dir / "orbit-security-mainwp.php").read_text(encoding="utf-8")
    for token in (
        "defined( 'ABSPATH' )",
        "current_user_can( 'manage_options' )",
        "check_admin_referer(",
        "wp_nonce_field(",
        "esc_html(",
        "esc_attr(",
        "cloudflare-dns.com/dns-query",
    ):
        if token not in php_src:
            raise ValueError(f"Missing security invariant '{token}' in orbit-security-mainwp.php")

    for banned in BANNED_PHP_CALLS:
        if banned in php_src:
            raise ValueError(f"Disallowed PHP call '{banned}' in orbit-security-mainwp.php")

    uninstall_src = (plugin_dir / "uninstall.php").read_text(encoding="utf-8")
    if "WP_UNINSTALL_PLUGIN" not in uninstall_src:
        raise ValueError("Missing WP_UNINSTALL_PLUGIN guard in uninstall.php")

    py_ver, php_ver, readme_ver = extract_versions(plugin_dir, pyproject_path)
    if not (py_ver == php_ver == readme_ver):
        raise ValueError(
            f"Version mismatch: pyproject={py_ver}, php={php_ver}, readme.txt={readme_ver}"
        )
    return py_ver


def build_plugin_zip(
    *,
    plugin_dir: Path = DEFAULT_PLUGIN_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    pyproject_path: Path = REPO_ROOT / "pyproject.toml",
) -> tuple[Path, Path, str]:
    """Validate and package the MainWP connector into a deterministic ZIP + SHA-256."""
    version = validate_plugin_dir(plugin_dir, pyproject_path)
    output_dir.mkdir(parents=True, exist_ok=True)

    zip_path = output_dir / f"{PLUGIN_SLUG}-{version}.zip"
    sha_path = output_dir / f"{PLUGIN_SLUG}-{version}.zip.sha256"

    files = sorted(p for p in plugin_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            arcname = f"{PLUGIN_SLUG}/{file_path.relative_to(plugin_dir).as_posix()}"
            zinfo = zipfile.ZipInfo(arcname, date_time=DETERMINISTIC_ZIP_TIME)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, file_path.read_bytes())

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_path.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    return zip_path, sha_path, digest


def main() -> int:
    parser = argparse.ArgumentParser(description="Package Orbit Security MainWP connector ZIP")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--check", action="store_true", help="Validate only without writing ZIP")
    args = parser.parse_args()

    if args.check:
        version = validate_plugin_dir(DEFAULT_PLUGIN_DIR, REPO_ROOT / "pyproject.toml")
        print(f"[OK] MainWP connector validated (version={version})")
        return 0

    zip_path, sha_path, digest = build_plugin_zip(output_dir=args.output_dir)
    print(f"[OK] Built {zip_path} (sha256={digest})")
    print(f"[OK] Checksum written to {sha_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
