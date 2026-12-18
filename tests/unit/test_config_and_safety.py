"""Unit tests: configuration, schema validation, redaction and path safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from samaritan.config import ProviderConfig, SafetyConfig, load_settings
from samaritan.errors import ConfigError, SafetyError, ValidationError
from samaritan.security.paths import (
    resolve_within,
    safe_extract_tar,
    safe_extract_zip,
    safe_name,
    safe_slug,
)
from samaritan.security.redaction import contains_secret, redact_text, redact_value
from samaritan.utils import sha256_bytes, sha256_text, single_line, truncate


def test_settings_defaults_to_workspace_root(tmp_path: Path) -> None:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    assert settings.paths.root == tmp_path
    assert settings.paths.db.parent.exists()
    assert settings.host == "127.0.0.1"


def test_settings_rejects_public_bind_address(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(env={"SAMARITAN_ROOT": str(tmp_path), "SAMARITAN_HOST": "0.0.0.0"})


def test_safety_defaults_are_deny_by_default() -> None:
    safety = SafetyConfig()
    assert safety.allow_live_target_testing is False
    assert safety.allow_report_submission is False
    assert safety.allow_network_fetch is False
    assert safety.allow_desktop_control is False
    view = safety.public_view()
    for flag in (
        "allow_live_target_testing",
        "allow_report_submission",
        "allow_desktop_control",
        "allow_network_fetch",
    ):
        assert view[flag] is False, f"{flag} must default to False"


def test_network_fetch_requires_explicit_opt_in(tmp_path: Path) -> None:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    assert settings.safety.allow_network_fetch is False
    enabled = load_settings(
        env={"SAMARITAN_ROOT": str(tmp_path), "SAMARITAN_ALLOW_NETWORK_FETCH": "1"}
    )
    assert enabled.safety.allow_network_fetch is True


def test_live_testing_is_impossible_to_enable(tmp_path: Path) -> None:
    """The platform has no live-testing capability, so the flag must be refused."""
    with pytest.raises(ConfigError):
        load_settings(
            env={"SAMARITAN_ROOT": str(tmp_path), "SAMARITAN_ALLOW_LIVE_TARGET_TESTING": "1"}
        )


def test_ensure_dirs_creates_layout(tmp_path: Path) -> None:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    for name in ("reports", "artifacts", "logs", "repos"):
        assert getattr(settings.paths, name).is_dir()


def test_provider_config_never_exposes_credentials() -> None:
    config = ProviderConfig(
        base_url="https://example.invalid/v1", model="m", api_key_env="DEMO_KEY"
    )
    env = {"DEMO_KEY": "sk-super-secret-value"}
    view = config.public_view(env)
    assert view["api_key_present"] is True
    assert "sk-super-secret-value" not in str(view)
    assert config.api_key(env) == "sk-super-secret-value"
    assert config.api_key({}) is None


@pytest.mark.parametrize(
    "text",
    [
        "PRIVATE_KEY=0x" + "a" * 64,
        "api_key = 'sk-live-abcdef0123456789'",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
        "seed phrase: word " * 3,
    ],
)
def test_redaction_removes_secret_material(text: str) -> None:
    redacted = redact_text(text)
    assert "0x" + "a" * 64 not in redacted or "REDACTED" in redacted
    assert "sk-live-abcdef0123456789" not in redacted


def test_contains_secret_detects_private_key() -> None:
    assert contains_secret("0x" + "b" * 64) is True
    assert contains_secret("just normal text about a contract") is False


def test_redact_value_walks_nested_structures() -> None:
    payload = {"outer": [{"key": "PRIVATE_KEY=" + "c" * 64}], "n": 1}
    cleaned = redact_value(payload)
    assert "c" * 64 not in str(cleaned)
    assert cleaned["n"] == 1


def test_resolve_within_blocks_traversal(tmp_path: Path) -> None:
    with pytest.raises(SafetyError):
        resolve_within(tmp_path, "../escape.txt")
    with pytest.raises(SafetyError):
        resolve_within(tmp_path, "C:/Windows/system32/cmd.exe")
    assert resolve_within(tmp_path, "nested/file.txt").name == "file.txt"


def test_safe_name_rejects_unsafe_identifiers() -> None:
    for bad in ("../../etc/passwd", "a/b", "a\\b", "..", ".", "", "a b", "../../x"):
        with pytest.raises(ValidationError):
            safe_name(bad)
    assert safe_name("Report_2024-01.v1") == "Report_2024-01.v1"


def test_safe_slug_normalises_arbitrary_text() -> None:
    assert safe_slug("  Hello World!  ") == "Hello-World"
    assert safe_slug("../../etc/passwd") == "etc-passwd"
    assert safe_slug("!!!", "fallback") == "fallback"
    assert len(safe_slug("x" * 200)) == 80


def test_safe_extract_zip_rejects_zip_slip(tmp_path: Path) -> None:
    import zipfile

    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")
    with pytest.raises(SafetyError):
        safe_extract_zip(archive, tmp_path / "out")
    assert not (tmp_path.parent / "escaped.txt").exists()


def test_safe_extract_zip_allows_contained_members(tmp_path: Path) -> None:
    import zipfile

    archive = tmp_path / "ok.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("pkg/file.txt", "hello")
    written = safe_extract_zip(archive, tmp_path / "out")
    assert written and (tmp_path / "out" / "pkg" / "file.txt").read_text() == "hello"


def test_safe_extract_tar_rejects_absolute_member(tmp_path: Path) -> None:
    import tarfile

    archive = tmp_path / "evil.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("/absolute.txt")
        info.size = 3
        import io

        tf.addfile(info, io.BytesIO(b"bad"))
    with pytest.raises(SafetyError):
        safe_extract_tar(archive, tmp_path / "out")


def test_utils_helpers() -> None:
    assert truncate("abcdef", 3).startswith("abc")
    assert truncate("abc", 10) == "abc"
    assert single_line("a\nb\tc") == "a b c"
    assert sha256_text("x") == sha256_text("x")
    assert sha256_text("x") != sha256_text("y")
    assert len(sha256_bytes(b"x")) == 64
