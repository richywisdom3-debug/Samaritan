"""Configuration and project paths.

Every path is derived from a single resolved project root so that no generated
artifact can escape the SAMARITAN workspace. Configuration is environment
driven, validated, and never contains hardcoded secrets.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError

ENV_PREFIX = "SAMARITAN_"

OPTIONAL_TOOLS = (
    "git",
    "forge",
    "cast",
    "anvil",
    "solc",
    "slither",
    "echidna",
    "myth",
    "npx",
    "node",
)

FORBIDDEN_MOUNT_TOKENS = ("id_rsa", "id_ed25519", ".ssh", ".gnupg", "wallet", "keystore")


def _root_from_env(env: Mapping[str, str]) -> Path | None:
    raw = env.get(ENV_PREFIX + "ROOT")
    return Path(raw).expanduser().resolve() if raw else None


def default_root() -> Path:
    """Project root: explicit env override, else the package's grandparent dir."""
    env_root = _root_from_env(os.environ)
    if env_root is not None:
        return env_root
    return Path(__file__).resolve().parents[2]


def _bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(ENV_PREFIX + key)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{ENV_PREFIX}{key} must be a boolean, got {raw!r}")


def _int(env: Mapping[str, str], key: str, default: int, lo: int, hi: int) -> int:
    raw = env.get(ENV_PREFIX + key)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{ENV_PREFIX}{key} must be an integer, got {raw!r}") from exc
    if not lo <= value <= hi:
        raise ConfigError(f"{ENV_PREFIX}{key} must be within [{lo}, {hi}], got {value}")
    return value


@dataclass
class Paths:
    root: Path
    data: Path
    repos: Path
    artifacts: Path
    reports: Path
    logs: Path
    db: Path
    templates: Path
    static: Path
    images: Path

    @classmethod
    def build(cls, root: Path) -> Paths:
        return cls(
            root=root,
            data=root / "data",
            repos=root / "data" / "repos",
            artifacts=root / "artifacts",
            reports=root / "reports",
            logs=root / "logs",
            db=root / "data" / "samaritan.db",
            templates=root / "templates",
            static=root / "static",
            images=root / "artifacts" / "images",
        )

    def ensure(self) -> None:
        for path in (self.data, self.repos, self.artifacts, self.reports, self.logs, self.images):
            path.mkdir(parents=True, exist_ok=True)

    def as_dict(self) -> dict[str, str]:
        return {
            "root": str(self.root),
            "data": str(self.data),
            "repos": str(self.repos),
            "artifacts": str(self.artifacts),
            "reports": str(self.reports),
            "logs": str(self.logs),
            "db": str(self.db),
            "templates": str(self.templates),
            "static": str(self.static),
            "images": str(self.images),
        }


@dataclass
class ProviderConfig:
    """An OpenAI-compatible or Anthropic-compatible model endpoint."""

    kind: str = "openai_compatible"
    base_url: str = ""
    model: str = ""
    api_key_env: str = ""
    timeout_s: int = 120
    max_retries: int = 2
    max_input_chars: int = 60000
    enabled: bool = False

    def api_key(self, env: Mapping[str, str] | None = None) -> str | None:
        env = env if env is not None else os.environ
        if not self.api_key_env:
            return None
        value = env.get(self.api_key_env)
        return value or None

    def public_view(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Never exposes the secret itself, only whether one is present."""
        return {
            "kind": self.kind,
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "api_key_present": bool(self.api_key(env)),
            "timeout_s": self.timeout_s,
            "max_retries": self.max_retries,
            "max_input_chars": self.max_input_chars,
            "enabled": self.enabled,
        }


@dataclass
class SafetyConfig:
    allow_live_target_testing: bool = False
    allow_report_submission: bool = False
    allow_desktop_control: bool = False
    allow_network_fetch: bool = False
    # Compiled (AST/data-flow) analysis via Slither. Off by default so an air-gapped
    # workspace never shells out unexpectedly, but strongly recommended: the in-tree
    # regex rules alone cannot see data-flow classes of bug.
    allow_external_analyzers: bool = False
    analyzer_timeout_s: int = 600
    poc_timeout_s: int = 300
    poc_memory_mb: int = 2048
    poc_cpu_parallelism: int = 1

    def public_view(self) -> dict[str, Any]:
        return {
            "allow_live_target_testing": self.allow_live_target_testing,
            "allow_report_submission": self.allow_report_submission,
            "allow_desktop_control": self.allow_desktop_control,
            "allow_network_fetch": self.allow_network_fetch,
            "allow_external_analyzers": self.allow_external_analyzers,
            "analyzer_timeout_s": self.analyzer_timeout_s,
            "poc_timeout_s": self.poc_timeout_s,
            "poc_memory_mb": self.poc_memory_mb,
            "poc_cpu_parallelism": self.poc_cpu_parallelism,
        }


@dataclass
class Settings:
    paths: Paths
    host: str = "127.0.0.1"
    port: int = 8420
    log_level: str = "INFO"
    max_request_bytes: int = 1_000_000
    max_upload_bytes: int = 20_000_000
    max_concurrent_tasks: int = 4
    provider: ProviderConfig = field(default_factory=ProviderConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    anthropic: ProviderConfig = field(default_factory=ProviderConfig)
    freepi: ProviderConfig = field(default_factory=ProviderConfig)

    def ensure_dirs(self) -> None:
        self.paths.ensure()

    def validate(self) -> None:
        if self.host not in {"127.0.0.1", "localhost", "::1"}:
            raise ConfigError(
                "The local API may only bind to loopback until authentication is "
                f"implemented; refusing host {self.host!r}."
            )
        if not (1 <= self.port <= 65535):
            raise ConfigError(f"Invalid port {self.port}")
        self.paths.ensure()
        for path in (self.paths.data, self.paths.reports, self.paths.artifacts):
            if not os.access(path, os.W_OK):
                raise ConfigError(f"Directory is not writable: {path}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "log_level": self.log_level,
            "max_request_bytes": self.max_request_bytes,
            "max_upload_bytes": self.max_upload_bytes,
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "paths": self.paths.as_dict(),
            "provider": self.provider.public_view(),
            "anthropic": self.anthropic.public_view(),
            "freepi": self.freepi.public_view(),
            "safety": self.safety.public_view(),
        }


def load_settings(env: Mapping[str, str] | None = None, root: Path | None = None) -> Settings:
    # ``env`` carries overrides only (the CLI passes --root/--db), so it is layered on
    # top of the process environment. Replacing it outright would silently discard
    # every SAMARITAN_* variable, leaving providers and safety flags permanently off.
    merged = dict(os.environ)
    if env is not None:
        merged.update(env)
    env = merged
    root_path = root or _root_from_env(env) or default_root()
    provider = ProviderConfig(
        kind=env.get(ENV_PREFIX + "PROVIDER_KIND", "openai_compatible"),
        base_url=env.get(ENV_PREFIX + "PROVIDER_BASE_URL", ""),
        model=env.get(ENV_PREFIX + "PROVIDER_MODEL", ""),
        api_key_env=env.get(ENV_PREFIX + "PROVIDER_API_KEY_ENV", ""),
        timeout_s=_int(env, "PROVIDER_TIMEOUT_S", 120, 1, 3600),
        max_retries=_int(env, "PROVIDER_MAX_RETRIES", 2, 0, 10),
        max_input_chars=_int(env, "PROVIDER_MAX_INPUT_CHARS", 60000, 1000, 2_000_000),
        enabled=_bool(env, "PROVIDER_ENABLED", bool(env.get(ENV_PREFIX + "PROVIDER_BASE_URL"))),
    )
    anthropic = ProviderConfig(
        kind="anthropic_compatible",
        base_url=env.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
        model=env.get(ENV_PREFIX + "ANTHROPIC_MODEL", ""),
        api_key_env="ANTHROPIC_API_KEY",
        enabled=bool(env.get("ANTHROPIC_API_KEY")),
    )
    # FreePi is a first-class optional provider, not a dependency: with no key and no
    # base URL it stays disabled and SAMARITAN runs entirely standalone.
    freepi = ProviderConfig(
        kind="openai_compatible",
        base_url=env.get(ENV_PREFIX + "FREEPI_BASE_URL", "https://api.freepi.ai/v1"),
        model=env.get(ENV_PREFIX + "FREEPI_MODEL", ""),
        api_key_env="FREEPI_API_KEY",
        timeout_s=_int(env, "FREEPI_TIMEOUT_S", 120, 1, 3600),
        max_retries=_int(env, "FREEPI_MAX_RETRIES", 2, 0, 10),
        max_input_chars=_int(env, "FREEPI_MAX_INPUT_CHARS", 60000, 1000, 2_000_000),
        enabled=_bool(
            env,
            "FREEPI_ENABLED",
            bool(env.get("FREEPI_API_KEY") and env.get(ENV_PREFIX + "FREEPI_MODEL")),
        ),
    )
    safety = SafetyConfig(
        allow_live_target_testing=_bool(env, "ALLOW_LIVE_TARGET_TESTING", False),
        allow_report_submission=_bool(env, "ALLOW_REPORT_SUBMISSION", False),
        allow_desktop_control=_bool(env, "ALLOW_DESKTOP_CONTROL", False),
        allow_network_fetch=_bool(env, "ALLOW_NETWORK_FETCH", False),
        allow_external_analyzers=_bool(env, "ALLOW_EXTERNAL_ANALYZERS", False),
        analyzer_timeout_s=_int(env, "ANALYZER_TIMEOUT_S", 600, 5, 7200),
        poc_timeout_s=_int(env, "POC_TIMEOUT_S", 300, 5, 7200),
        poc_memory_mb=_int(env, "POC_MEMORY_MB", 2048, 128, 131072),
        poc_cpu_parallelism=_int(env, "POC_CPU_PARALLELISM", 1, 1, 64),
    )
    if safety.allow_live_target_testing:
        raise ConfigError(
            "Live target testing is not implemented and cannot be enabled. SAMARITAN performs "
            "local analysis and local PoC execution only; remove "
            "SAMARITAN_ALLOW_LIVE_TARGET_TESTING."
        )
    settings = Settings(
        paths=Paths.build(root_path),
        host=env.get(ENV_PREFIX + "HOST", "127.0.0.1"),
        port=_int(env, "PORT", 8420, 1, 65535),
        log_level=env.get(ENV_PREFIX + "LOG_LEVEL", "INFO").upper(),
        max_request_bytes=_int(env, "MAX_REQUEST_BYTES", 1_000_000, 1024, 100_000_000),
        max_upload_bytes=_int(env, "MAX_UPLOAD_BYTES", 20_000_000, 1024, 500_000_000),
        max_concurrent_tasks=_int(env, "MAX_CONCURRENT_TASKS", 4, 1, 64),
        provider=provider,
        anthropic=anthropic,
        freepi=freepi,
        safety=safety,
    )
    settings.validate()
    return settings


_settings: Settings | None = None


def get_settings(refresh: bool = False) -> Settings:
    global _settings
    if _settings is None or refresh:
        _settings = load_settings()
    return _settings
