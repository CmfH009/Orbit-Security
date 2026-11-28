from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PHP_FILE = ROOT / "integrations" / "mainwp-orbit-security" / "orbit-security-mainwp.php"
README_FILE = ROOT / "integrations" / "mainwp-orbit-security" / "README.md"


def test_mainwp_connector_files_exist():
    assert PHP_FILE.is_file(), f"Missing MainWP plugin file at {PHP_FILE}"
    assert README_FILE.is_file(), f"Missing MainWP README at {README_FILE}"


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
