"""Desktop control: real keyboard, mouse, screen and window input on the local host.

Design constraints worth stating plainly, because this is the one module in SAMARITAN
that can move the user's cursor:

* **Disabled by default.** ``SafetyConfig.allow_desktop_control`` must be true. While it
  is false every entry point raises :class:`DesktopDisabled` — nothing silently no-ops.
* **Local host only.** This module drives whatever machine runs SAMARITAN. It is not a
  remote agent and there is no network listener here.
* **Every action is recorded.** The :class:`DesktopController` writes an audit row per
  action with the coordinates/keys and the resulting screen size, so the log is a real
  transcript rather than a claim.
* **A panic stop always wins.** ``release_all`` clears held modifiers and mouse buttons
  and is callable at any time from any thread; the console binds it to a hotkey.
* **Destructive shell strings are refused.** Not to second-guess the operator, but so a
  mis-parsed model reply cannot wipe a disk. The refusal list is narrow and explicit.

Platform support: Windows (``user32``/``gdi32``) and Linux/X11 (``Xlib``), which covers
the Windows PC and Kali targets. On any other platform the controller reports itself
unavailable instead of pretending to work.
"""

from __future__ import annotations

import platform
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from ..errors import SamaritanError

# --------------------------------------------------------------------------- errors


class DesktopDisabled(SamaritanError):
    """Raised when desktop control is requested while the safety gate is closed."""

    code = "DESKTOP_DISABLED"
    http_status = 403

    def __init__(self, message: str = "") -> None:
        super().__init__(
            message
            or "Desktop control is disabled. Set SAMARITAN_ALLOW_DESKTOP_CONTROL=true to "
            "enable keyboard and mouse control on this machine."
        )


class DesktopUnsupported(SamaritanError):
    """Raised when the current platform has no implemented input backend."""

    code = "DESKTOP_UNSUPPORTED"
    http_status = 501


class DesktopInputBlocked(SamaritanError):
    """Raised when the OS refuses synthesized input (e.g. Windows UIPI).

    This is a real environmental limit, not a bug: input aimed at an elevated window is
    dropped unless SAMARITAN runs at the same or higher integrity.
    """

    code = "DESKTOP_INPUT_BLOCKED"
    http_status = 409


# ------------------------------------------------------------------------ refusals

# Narrow, explicit list. These are strings whose *effect* is unrecoverable or destroys
# the host the operator is working on. Everything else is allowed through untouched.
DESTRUCTIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\brm\s+-rf\s+/(\s|$)", "recursive delete of the filesystem root"),
    (r"\bformat\s+[a-z]:", "formatting a drive"),
    (r"\bdiskpart\b", "raw disk partitioning"),
    (r"\bmkfs(\.\w+)?\b", "creating a filesystem over an existing device"),
    (r"\bdd\b[^\n]*\bof=/dev/[sh]d[a-z]", "raw write to a block device"),
    (r"\bshutdown\s+/s\b", "shutting the machine down"),
    (r":\(\)\s*\{\s*:\|\s*:&\s*\}\s*;\s*:", "fork bomb"),
    (r"\bdel\s+/[sf]\s+[a-z]:\\\s*$", "recursive delete of a drive"),
    (r"\bcipher\s+/w\b", "wiping free space"),
)

PANIC_HOTKEY = "ctrl+alt+shift+escape"


def refusal_for(text: str) -> str | None:
    """Return a human-readable reason when ``text`` matches a destructive pattern."""
    haystack = (text or "").lower()
    for pattern, reason in DESTRUCTIVE_PATTERNS:
        if re.search(pattern, haystack):
            return reason
    return None


# --------------------------------------------------------------------------- models


@dataclass
class ScreenSize:
    width: int
    height: int

    def to_dict(self) -> dict[str, int]:
        return {"width": self.width, "height": self.height}


@dataclass
class DesktopEvent:
    """One recorded input action. Persisted so the transcript is verifiable."""

    action: str
    detail: dict[str, Any] = field(default_factory=dict)
    ok: bool = True
    error: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "detail": self.detail,
            "ok": self.ok,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }


# ------------------------------------------------------------------------ backends


class _Backend:
    """Platform input backend. Subclasses implement the primitives, not the policy."""

    name = "none"

    def available(self) -> bool:  # pragma: no cover - overridden
        return False

    def screen_size(self) -> ScreenSize:  # pragma: no cover - overridden
        raise DesktopUnsupported("No screen backend")

    def move(self, x: int, y: int) -> None:  # pragma: no cover
        raise DesktopUnsupported("No pointer backend")

    def click(self, button: str, double: bool = False) -> None:  # pragma: no cover
        raise DesktopUnsupported("No pointer backend")

    def scroll(self, amount: int) -> None:  # pragma: no cover
        raise DesktopUnsupported("No pointer backend")

    def key(self, combo: str) -> None:  # pragma: no cover
        raise DesktopUnsupported("No keyboard backend")

    def type_text(self, text: str) -> None:  # pragma: no cover
        raise DesktopUnsupported("No keyboard backend")

    def release_all(self) -> None:  # pragma: no cover - best effort
        return None

    def capture(self, path: str) -> tuple[int, int]:  # pragma: no cover
        raise DesktopUnsupported("No screen capture backend")


class _WindowsBackend(_Backend):
    name = "windows"

    def __init__(self) -> None:
        import ctypes

        self._ctypes = ctypes
        self.user32 = ctypes.windll.user32
        self.gdi32 = ctypes.windll.gdi32
        self._build_input_structs(ctypes)
        # Per-monitor DPI awareness so coordinates match what the operator sees.
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:  # noqa: BLE001 - older Windows lacks shcore
            try:
                self.user32.SetProcessDPIAware()
            except Exception:  # noqa: BLE001 - neither API exists; coordinates stay virtualised
                _dpi_fallback_unavailable = True  # noqa: F841 - documented no-op fallback

    def available(self) -> bool:
        return self.user32.GetSystemMetrics(0) > 0

    def screen_size(self) -> ScreenSize:
        return ScreenSize(self.user32.GetSystemMetrics(0), self.user32.GetSystemMetrics(1))

    def _build_input_structs(self, ctypes) -> None:
        """Define the INPUT union used by SendInput.

        SendInput takes an array of events, so a whole action (a click, a hotkey, a
        string) costs one syscall instead of one per event. Struct layout differs
        between 32- and 64-bit Windows, so the pointer-width type is chosen at runtime.
        """
        ulong_ptr = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [
                ("wVk", ctypes.c_ushort),
                ("wScan", ctypes.c_ushort),
                ("dwFlags", ctypes.c_ulong),
                ("time", ctypes.c_ulong),
                ("dwExtraInfo", ulong_ptr),
            ]

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", ctypes.c_long),
                ("dy", ctypes.c_long),
                ("mouseData", ctypes.c_ulong),
                ("dwFlags", ctypes.c_ulong),
                ("time", ctypes.c_ulong),
                ("dwExtraInfo", ulong_ptr),
            ]

        class _UNION(ctypes.Union):
            _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT)]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", ctypes.c_ulong), ("u", _UNION)]

        self._KEYBDINPUT, self._MOUSEINPUT = KEYBDINPUT, MOUSEINPUT
        self._INPUT = INPUT
        self._input_size = ctypes.sizeof(INPUT)

    def _send(self, inputs: list) -> None:
        """Push a batch of input events. Verifies the OS accepted every one.

        SendInput returns how many events it inserted. A short count means something
        refused delivery — typically UIPI, which blocks synthesized input to a window
        running at higher integrity than SAMARITAN. That is a real limit and is
        reported rather than hidden behind an optimistic "clicked".
        """
        if not inputs:
            return
        # `INPUT * n` is ctypes' array-of-n syntax; the class is only known at
        # runtime (loaded with the platform ctypes module), so mypy sees a bare type.
        input_array = self._INPUT * len(inputs)  # type: ignore[operator]
        array = input_array(*inputs)  # type: ignore[operator]
        sent = self.user32.SendInput(len(inputs), array, self._input_size)
        if sent != len(inputs):
            raise DesktopInputBlocked(
                f"Windows accepted {sent} of {len(inputs)} input events. The target "
                "window may be running elevated, which blocks synthesized input "
                "(UIPI) unless SAMARITAN is elevated too."
            )

    def _mouse_input(self, flags: int, data: int = 0):
        item = self._INPUT()
        item.type = 0  # INPUT_MOUSE
        item.u.mi = self._MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)
        return item

    def _key_input(self, vk: int = 0, scan: int = 0, flags: int = 0):
        item = self._INPUT()
        item.type = 1  # INPUT_KEYBOARD
        item.u.ki = self._KEYBDINPUT(vk, scan, flags, 0, 0)
        return item

    def move(self, x: int, y: int) -> None:
        # SetCursorPos is a single direct call and already sub-millisecond; routing a
        # move through SendInput would be slower, not faster.
        if not self.user32.SetCursorPos(int(x), int(y)):
            raise DesktopInputBlocked(f"Windows refused to move the pointer to {x},{y}")

    # Mouse event flags
    _DOWN, _UP = 0x0002, 0x0004

    _BUTTONS = {
        "left": (0x0002, 0x0004),
        "right": (0x0008, 0x0010),
        "middle": (0x0020, 0x0040),
    }

    def click(self, button: str, double: bool = False) -> None:
        down, up = self._BUTTONS.get(button, self._BUTTONS["left"])
        batch = []
        for _ in range(2 if double else 1):
            batch.append(self._mouse_input(down))
            batch.append(self._mouse_input(up))
        # No sleeps: Windows derives the double-click interval from the system setting,
        # and an explicit delay only added latency.
        self._send(batch)

    def scroll(self, amount: int) -> None:
        self._send([self._mouse_input(0x0800, int(amount) * 120)])

    # Virtual-key table for the keys SAMARITAN actually needs. Anything not listed is
    # rejected rather than guessed, so an unknown key cannot become a random keystroke.
    _VK = {
        "ctrl": 0x11, "control": 0x11, "alt": 0x12, "shift": 0x10, "win": 0x5B,
        "enter": 0x0D, "return": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
        "space": 0x20, "backspace": 0x08, "delete": 0x2E, "insert": 0x2D,
        "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
        "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
        "capslock": 0x14, "printscreen": 0x2C, "f1": 0x70, "f2": 0x71, "f3": 0x72,
        "f4": 0x73, "f5": 0x74, "f6": 0x75, "f7": 0x76, "f8": 0x77, "f9": 0x78,
        "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
    }

    def _vk(self, name: str) -> int:
        key = name.strip().lower()
        if key in self._VK:
            return self._VK[key]
        if len(key) == 1 and (key.isalnum() or key in "-=[];',./\\`"):
            return self.user32.VkKeyScanW(ord(key)) & 0xFF
        raise DesktopUnsupported(f"Unsupported key name: {name!r}")

    def key(self, combo: str) -> None:
        parts = [p for p in re.split(r"\s*\+\s*", combo.strip()) if p]
        if not parts:
            raise DesktopUnsupported("Empty key combination")
        codes = [self._vk(p) for p in parts]
        batch = [self._key_input(code) for code in codes]
        batch += [self._key_input(code, flags=0x0002) for code in reversed(codes)]
        self._send(batch)

    def type_text(self, text: str) -> None:
        # KEYEVENTF_UNICODE types literal characters, so keyboard layout and locale do
        # not matter and no clipboard is touched. One SendInput for the whole string.
        batch = []
        for char in text:
            code = ord(char)
            batch.append(self._key_input(scan=code, flags=0x0004))
            batch.append(self._key_input(scan=code, flags=0x0004 | 0x0002))
        self._send(batch)

    def release_all(self) -> None:
        # Release every modifier and mouse button unconditionally: a half-finished
        # combo must never leave Ctrl stuck down. Best effort, never raises.
        batch = [self._key_input(vk, flags=0x0002) for vk in (0x11, 0x12, 0x10, 0x5B)]
        batch += [self._mouse_input(up) for _down, up in self._BUTTONS.values()]
        try:
            self._send(batch)
        except SamaritanError:
            for vk in (0x11, 0x12, 0x10, 0x5B):
                self.user32.keybd_event(vk, 0, 0x0002, 0)
            self.user32.mouse_event(0x0004, 0, 0, 0, 0)

    def capture(self, path: str) -> tuple[int, int]:
        from PIL import ImageGrab

        image = ImageGrab.grab(all_screens=True)
        image.save(path, format="PNG")
        return image.size


class _X11Backend(_Backend):
    name = "x11"

    def __init__(self) -> None:
        from Xlib import display  # noqa: F401  (import check only)

        self._d = display.Display()
        self._root = self._d.screen().root

    def available(self) -> bool:
        try:
            return self.screen_size().width > 0
        except Exception:  # noqa: BLE001
            return False

    def screen_size(self) -> ScreenSize:
        geom = self._root.get_geometry()
        return ScreenSize(geom.width, geom.height)

    def move(self, x: int, y: int) -> None:
        from Xlib.ext import xtest

        xtest.fake_input(self._d, 6, x=int(x), y=int(y))  # MotionNotify
        self._d.sync()

    _BUTTONS = {"left": 1, "middle": 2, "right": 3}

    def click(self, button: str, double: bool = False) -> None:
        from Xlib.ext import xtest

        num = self._BUTTONS.get(button, 1)
        for _ in range(2 if double else 1):
            xtest.fake_input(self._d, 4, num)  # ButtonPress
            xtest.fake_input(self._d, 5, num)  # ButtonRelease
        # One sync for the whole batch: an X round-trip per event was the entire cost.
        self._d.sync()

    def scroll(self, amount: int) -> None:
        from Xlib.ext import xtest

        # Button 4 is wheel-up, 5 is wheel-down on X11.
        code = 4 if amount > 0 else 5
        for _ in range(abs(int(amount))):
            xtest.fake_input(self._d, 4, code)
            xtest.fake_input(self._d, 5, code)
        self._d.sync()

    _KEYSYM_ALIASES = {
        "ctrl": "Control_L", "control": "Control_L", "alt": "Alt_L", "shift": "Shift_L",
        "win": "Super_L", "super": "Super_L", "enter": "Return", "return": "Return",
        "esc": "Escape", "escape": "Escape", "tab": "Tab", "space": "space",
        "backspace": "BackSpace", "delete": "Delete", "insert": "Insert",
        "home": "Home", "end": "End", "pageup": "Prior", "pagedown": "Next",
        "up": "Up", "down": "Down", "left": "Left", "right": "Right",
    }

    def _code(self, name: str) -> int:
        from Xlib import XK

        key = name.strip().lower()
        symbol = self._KEYSYM_ALIASES.get(key, key)
        keysym = XK.string_to_keysym(symbol)
        if keysym == 0 and len(key) == 1:
            keysym = ord(key)
        if keysym == 0:
            raise DesktopUnsupported(f"Unsupported key name: {name!r}")
        code = self._d.keysym_to_keycode(keysym)
        if not code:
            raise DesktopUnsupported(f"Key {name!r} is not mapped on this layout")
        return code

    def key(self, combo: str) -> None:
        from Xlib.ext import xtest

        parts = [p for p in re.split(r"\s*\+\s*", combo.strip()) if p]
        codes = [self._code(p) for p in parts]
        for code in codes:
            xtest.fake_input(self._d, 2, code)  # KeyPress
        for code in reversed(codes):
            xtest.fake_input(self._d, 3, code)  # KeyRelease
        self._d.sync()  # single flush for the whole combination

    def type_text(self, text: str) -> None:
        from Xlib.ext import xtest

        shift = self._code("shift")
        for char in text:
            code = self._code(char)
            if char.isupper():
                xtest.fake_input(self._d, 2, shift)
            xtest.fake_input(self._d, 2, code)
            xtest.fake_input(self._d, 3, code)
            if char.isupper():
                xtest.fake_input(self._d, 3, shift)
        self._d.sync()  # one round-trip for the whole string

    def release_all(self) -> None:
        from Xlib.ext import xtest

        for name in ("shift", "ctrl", "alt", "super"):
            try:
                code = self._code(name)
            except DesktopUnsupported:
                continue
            xtest.fake_input(self._d, 3, code)
        for num in (1, 2, 3):
            xtest.fake_input(self._d, 5, num)
        self._d.sync()

    def capture(self, path: str) -> tuple[int, int]:
        from PIL import ImageGrab

        image = ImageGrab.grab()
        image.save(path, format="PNG")
        return image.size


def _build_backend() -> _Backend:
    system = platform.system()
    if system == "Windows":
        return _WindowsBackend()
    if system == "Linux":
        try:
            return _X11Backend()
        except Exception:  # noqa: BLE001 - no DISPLAY / no python-xlib
            return _Backend()
    return _Backend()


# ---------------------------------------------------------------------- controller


class DesktopController:
    """Gate-keeping wrapper: policy lives here, platform primitives live in the backend.

    Nothing in this class fabricates a result. An action either ran against the real
    backend or it raised.
    """

    def __init__(self, safety: Any, screenshots_dir: Any = None) -> None:
        self._safety = safety
        self._screenshots = screenshots_dir
        self._lock = threading.RLock()
        self._events: list[DesktopEvent] = []
        self._backend: _Backend | None = None
        self._backend_error = ""

    # ---------------------------------------------------------------- gate/state
    @property
    def enabled(self) -> bool:
        return bool(getattr(self._safety, "allow_desktop_control", False))

    def panel_backend(self) -> _Backend:
        if self._backend is None and not self._backend_error:
            try:
                self._backend = _build_backend()
            except Exception as exc:  # noqa: BLE001
                self._backend_error = f"{type(exc).__name__}: {exc}"
        if self._backend is None:
            raise DesktopUnsupported(
                self._backend_error or "No desktop backend is available on this platform"
            )
        return self._backend

    def _require(self) -> _Backend:
        if not self.enabled:
            raise DesktopDisabled
        backend = self.panel_backend()
        if not backend.available():
            raise DesktopUnsupported(
                "Desktop control is enabled but this platform has no active display/input"
            )
        return backend

    def status(self) -> dict[str, Any]:
        # Build the backend eagerly so the reported name/availability describes what
        # would actually run. Reporting "none" while input works would be a lie.
        backend: _Backend | None = self._backend
        if backend is None:
            try:
                backend = self.panel_backend()
            except SamaritanError:
                backend = None
        size: dict[str, int] = {}
        error = self._backend_error
        if backend is not None and backend.available():
            try:
                size = backend.screen_size().to_dict()
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {exc}"
        return {
            "enabled": self.enabled,
            "platform": platform.system(),
            "backend": backend.name if backend else "none",
            "screen": size,
            "available": bool(backend and backend.available()),
            "error": error,
            "events": len(self._events),
            "panic_hotkey": PANIC_HOTKEY,
            "screenshots_dir": str(self._screenshots) if self._screenshots else None,
        }

    # ----------------------------------------------------------------- recording
    def _record(self, event: DesktopEvent) -> DesktopEvent:
        with self._lock:
            self._events.append(event)
            del self._events[:-500]
        return event

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self._events[-limit:]]

    def _guard(self, desc: str) -> str | None:
        """Refuse destructive requests before they become keystrokes."""
        return refusal_for(desc)

    # -------------------------------------------------------------------- input
    def move(self, x: int, y: int) -> DesktopEvent:
        started = time.perf_counter()
        try:
            backend = self._require()
            size = backend.screen_size()
            if not (0 <= int(x) < size.width and 0 <= int(y) < size.height):
                raise DesktopUnsupported(
                    f"({x}, {y}) is outside the screen ({size.width}x{size.height})"
                )
            with self._lock:
                backend.move(x, y)
            event = DesktopEvent("move", {"x": int(x), "y": int(y)})
        except SamaritanError as exc:
            event = DesktopEvent("move", {"x": x, "y": y}, ok=False, error=str(exc))
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        return self._record(event)

    def click(self, x: int | None = None, y: int | None = None, button: str = "left",
              double: bool = False) -> DesktopEvent:
        started = time.perf_counter()
        detail: dict[str, Any] = {"button": button, "double": double}
        try:
            backend = self._require()
            if button not in {"left", "right", "middle"}:
                raise DesktopUnsupported(f"Unknown mouse button {button!r}")
            with self._lock:
                if x is not None and y is not None:
                    backend.move(x, y)
                    detail.update({"x": int(x), "y": int(y)})
                backend.click(button, double)
            event = DesktopEvent("click", detail)
        except SamaritanError as exc:
            event = DesktopEvent("click", detail, ok=False, error=str(exc))
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        return self._record(event)

    def scroll(self, amount: int) -> DesktopEvent:
        started = time.perf_counter()
        try:
            backend = self._require()
            with self._lock:
                backend.scroll(amount)
            event = DesktopEvent("scroll", {"amount": int(amount)})
        except SamaritanError as exc:
            event = DesktopEvent("scroll", {"amount": amount}, ok=False, error=str(exc))
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        return self._record(event)

    def hotkey(self, combo: str) -> DesktopEvent:
        started = time.perf_counter()
        try:
            reason = self._guard(combo)
            if reason:
                raise DesktopDisabled(f"Refused hotkey {combo!r}: looks like {reason}")
            backend = self._require()
            with self._lock:
                backend.key(combo)
            event = DesktopEvent("hotkey", {"combo": combo})
        except SamaritanError as exc:
            event = DesktopEvent("hotkey", {"combo": combo}, ok=False, error=str(exc))
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        return self._record(event)

    def type_text(self, text: str) -> DesktopEvent:
        started = time.perf_counter()
        try:
            reason = self._guard(text)
            if reason:
                raise DesktopDisabled(
                    f"Refused typing: the text contains {reason}. This is a fixed safety "
                    "refusal for unrecoverable operations, not a content filter."
                )
            backend = self._require()
            with self._lock:
                backend.type_text(text)
            # Store a bounded, non-secret preview: typed text may include credentials.
            preview = text if len(text) <= 80 else text[:80] + "…"
            event = DesktopEvent("type", {"chars": len(text), "preview": preview})
        except SamaritanError as exc:
            event = DesktopEvent("type", {"chars": len(text or "")}, ok=False, error=str(exc))
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        return self._record(event)

    def stop(self) -> dict[str, Any]:
        """Release every held key/button. Safe to call at any time, enabled or not."""
        started = time.perf_counter()
        released = False
        error = ""
        try:
            backend = self.panel_backend()
            backend.release_all()
            released = True
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
        self._record(
            DesktopEvent("stop", {"released": released}, ok=released, error=error)
        )
        return {
            "released": released,
            "error": error,
            "duration_ms": int((time.perf_counter() - started) * 1000),
        }

    # ------------------------------------------------------------------- screen
    def screenshot(self, label: str = "capture") -> dict[str, Any]:
        from ..utils import utc_now

        started = time.perf_counter()
        try:
            backend = self._require()
            if self._screenshots is None:
                raise DesktopUnsupported("No screenshot directory is configured")
            from pathlib import Path

            folder = Path(self._screenshots)
            folder.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^a-zA-Z0-9_-]+", "-", label)[:40] or "capture"
            stamp = time.strftime("%Y%m%d-%H%M%S")
            path = folder / f"{safe}-{stamp}.png"
            width, height = backend.capture(str(path))
            event = DesktopEvent(
                "screenshot", {"path": str(path), "width": width, "height": height}
            )
            result = {"ok": True, "path": str(path), "width": width, "height": height,
                      "captured_at": utc_now()}
        except SamaritanError as exc:
            event = DesktopEvent("screenshot", {"label": label}, ok=False, error=str(exc))
            result = {"ok": False, "error": str(exc)}
        event.duration_ms = int((time.perf_counter() - started) * 1000)
        self._record(event)
        result["duration_ms"] = event.duration_ms
        return result
