"""Structured error hierarchy.

The whole application raises these instead of bare ``Exception`` so that the
CLI, API and GUI can always map a failure to an explicit, non-fabricated state.
"""

from __future__ import annotations

from typing import Any


class SamaritanError(Exception):
    """Base class for all SAMARITAN errors."""

    code = "SAMARITAN_ERROR"
    http_status = 500

    def __init__(self, message: str, **context: Any) -> None:
        super().__init__(message)
        self.message = message
        self.context: dict[str, Any] = context

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "context": self.context}

    def __str__(self) -> str:  # pragma: no cover - trivial
        if not self.context:
            return self.message
        return f"{self.message} ({self.context})"


class ConfigError(SamaritanError):
    code = "CONFIG_ERROR"


class ValidationError(SamaritanError):
    code = "VALIDATION_ERROR"
    http_status = 400


class OutOfRangeError(ValidationError):
    """A well-formed request whose values fall outside the screen or allowed range."""

    code = "OUT_OF_RANGE"


class NotFoundError(SamaritanError):
    code = "NOT_FOUND"
    http_status = 404


class ConflictError(SamaritanError):
    code = "CONFLICT"
    http_status = 409


class SafetyError(SamaritanError):
    """Raised when a safety / authorization gate refuses an action."""

    code = "SAFETY_BLOCKED"
    http_status = 403


class ScopeBlockedError(SafetyError):
    code = "SCOPE_BLOCKED"


class ToolUnavailableError(SamaritanError):
    code = "TOOL_UNAVAILABLE"
    http_status = 503


class ToolExecutionError(SamaritanError):
    code = "TOOL_EXECUTION_FAILED"
    http_status = 500


class ProviderError(SamaritanError):
    code = "MODEL_PROVIDER_ERROR"
    http_status = 502


class PolicyUnavailableError(SamaritanError):
    """Program policy could not be retrieved or verified."""

    code = "POLICY_UNAVAILABLE"
    http_status = 503
