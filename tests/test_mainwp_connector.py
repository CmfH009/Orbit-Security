import importlib.util
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = ROOT / "integrations" / "mainwp-orbit-security"
PHP_FILE = PLUGIN_DIR / "orbit-security-mainwp.php"
README_FILE = PLUGIN_DIR / "README.md"
WP_README_FILE = PLUGIN_DIR / "readme.txt"
INDEX_FILE = PLUGIN_DIR / "index.php"
UNINSTALL_FILE = PLUGIN_DIR / "uninstall.php"
PACKAGER_PATH = ROOT / "scripts" / "package_mainwp_connector.py"


def test_mainwp_connector_files_exist():
    for path in (PHP_FILE, README_FILE, WP_README_FILE, INDEX_FILE, UNINSTALL_FILE):
        assert path.is_file(), f"Missing MainWP plugin file at {path}"


def test_mainwp_connector_security_invariants():
    src = PHP_FILE.read_text(encoding="utf-8")
    assert "defined( 'ABSPATH' )" in src
    assert "current_user_can( 'manage_options' )" in src
    assert "check_admin_referer(" in src
    assert "wp_nonce_field(" in src
    assert "esc_html(" in src
    assert "esc_attr(" in src
    assert "cloudflare-dns.com/dns-query" in src
    for banned in ("eval(", "shell_exec(", "system(", "passthru(", "exec("):
        assert banned not in src, f"Disallowed PHP call found: {banned}"

    uninstall_src = UNINSTALL_FILE.read_text(encoding="utf-8")
    assert "WP_UNINSTALL_PLUGIN" in uninstall_src
    assert "orbit_security_mainwp_settings" in uninstall_src


def test_mainwp_connector_version_parity_and_zip_packaging(tmp_path):
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected_version = pyproject["project"]["version"]
    assert f"Version:           {expected_version}" in PHP_FILE.read_text(encoding="utf-8")
    assert f"Stable tag: {expected_version}" in WP_README_FILE.read_text(encoding="utf-8")

    spec = importlib.util.spec_from_file_location("package_mainwp_connector", PACKAGER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    zip_path, sha_path, digest = mod.build_plugin_zip(output_dir=tmp_path)
    assert zip_path.is_file()
    assert sha_path.is_file()
    assert len(digest) == 64

    with zipfile.ZipFile(zip_path, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        for rel in ("orbit-security-mainwp.php", "readme.txt", "README.md", "index.php", "uninstall.php"):
            assert f"orbit-security-mainwp/{rel}" in names
