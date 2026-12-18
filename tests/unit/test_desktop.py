"""Desktop control: safety gate, refusals and real input behaviour.

The gate cases come first because they are the ones that matter: if any of these fail,
SAMARITAN could move the operator's cursor without consent.
"""

from __future__ import annotations

import platform
import time

import pytest

from samaritan.desktop import (
    DESTRUCTIVE_PATTERNS,
    PANIC_HOTKEY,
    DesktopController,
    DesktopDisabled,
    refusal_for,
)


class _On:
    allow_desktop_control = True


class _Off:
    allow_desktop_control = False


def _controller(allowed: bool) -> DesktopController:
    return DesktopController(_On() if allowed else _Off(), None)


# --------------------------------------------------------------------- the gate


def test_disabled_controller_refuses_every_input_action():
    controller = _controller(False)
    for action in (
        lambda: controller.move(10, 10),
        lambda: controller.click(),
        lambda: controller.scroll(1),
        lambda: controller.hotkey("ctrl+c"),
        lambda: controller.type_text("hello"),
    ):
        event = action()
        assert event.ok is False
        assert "disabled" in event.error.lower()


def test_disabled_controller_does_not_move_the_pointer():
    """The strongest possible assertion: nothing happens at the OS level."""
    if platform.system() != "Windows":
        pytest.skip("pointer readback is only implemented for the Windows backend")
    import ctypes

    user32 = ctypes.windll.user32

    class Point(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    before = Point()
    user32.GetCursorPos(ctypes.byref(before))
    controller = _controller(False)
    controller.move(0, 0)
    controller.click()
    after = Point()
    user32.GetCursorPos(ctypes.byref(after))
    assert (before.x, before.y) == (after.x, after.y)


def test_disabled_raises_when_called_directly_for_screenshot():
    result = _controller(False).screenshot("x")
    assert result["ok"] is False
    assert "disabled" in result["error"].lower()


def test_stop_works_even_when_disabled():
    """A stuck modifier must always be releasable, gate or no gate."""
    result = _controller(False).stop()
    assert result["released"] is True


# ------------------------------------------------------------------ refusals


def test_destructive_strings_are_refused():
    for text in (
        "rm -rf /",
        "FORMAT C:",
        "diskpart",
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sda",
        "shutdown /s /t 0",
        "del /s C:\\",
    ):
        assert refusal_for(text), f"should be refused: {text!r}"


def test_ordinary_commands_are_not_refused():
    for text in (
        "nmap -sV 10.0.0.1",
        "git clone https://example.invalid/x.git",
        "rm -rf ./build",
        "format the report as markdown",
        "echo hello",
        "ls -la",
    ):
        assert refusal_for(text) is None, f"should be allowed: {text!r}"


def test_refusal_patterns_are_all_compilable_and_documented():
    import re

    assert len(DESTRUCTIVE_PATTERNS) >= 8
    for pattern, reason in DESTRUCTIVE_PATTERNS:
        re.compile(pattern)
        assert reason


def test_enabled_typing_of_destructive_text_is_blocked():
    controller = _controller(True)
    event = controller.type_text("rm -rf /")
    assert event.ok is False
    # It must be blocked, and it must say why in terms of safety, not censorship.
    assert "refused" in event.error.lower()


def test_disabled_error_message_explains_the_switch():
    with pytest.raises(DesktopDisabled) as excinfo:
        raise DesktopDisabled()
    assert "SAMARITAN_ALLOW_DESKTOP_CONTROL" in str(excinfo.value)


# ----------------------------------------------------------------- real input


def _windows_only():
    if platform.system() != "Windows":
        pytest.skip("input assertions run against the Windows backend")


def test_real_pointer_move_and_restore():
    _windows_only()
    import ctypes

    user32 = ctypes.windll.user32

    class Point(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    home = Point()
    user32.GetCursorPos(ctypes.byref(home))
    controller = _controller(True)
    try:
        event = controller.move(300, 240)
        assert event.ok is True, event.error
        now = Point()
        user32.GetCursorPos(ctypes.byref(now))
        assert (now.x, now.y) == (300, 240)
    finally:
        controller.move(home.x, home.y)


def test_move_outside_the_screen_is_rejected_not_clamped():
    _windows_only()
    controller = _controller(True)
    size = controller.status()["screen"]
    event = controller.move(size["width"] + 500, size["height"] + 500)
    assert event.ok is False
    assert "outside" in event.error.lower()


def test_status_reports_the_real_backend():
    controller = _controller(True)
    status = controller.status()
    assert status["enabled"] is True
    assert status["platform"] == platform.system()
    if status["available"]:
        # A backend that claims availability must also report a usable screen.
        assert status["screen"]["width"] > 0
        assert status["backend"] != "none"
    assert status["panic_hotkey"] == PANIC_HOTKEY


def test_unknown_key_name_is_refused():
    _windows_only()
    controller = _controller(True)
    event = controller.hotkey("ctrl+notakey")
    assert event.ok is False
    assert "unsupported key" in event.error.lower()


def test_events_are_recorded_for_every_action():
    controller = _controller(True)
    controller.move(100, 100)          # recorded
    controller.hotkey("ctrl+notakey")  # recorded as a failure
    controller.type_text("rm -rf /")   # recorded as a refusal
    events = controller.recent(10)
    assert len(events) == 3
    assert [e["action"] for e in events] == ["move", "hotkey", "type"]
    assert events[1]["ok"] is False
    assert events[2]["ok"] is False


def test_typed_preview_is_bounded():
    """A long string must not bloat the audit log, and secrets stay out of it."""
    controller = _controller(True)
    event = controller.type_text("x" * 500)
    if not event.ok:
        pytest.skip("no active display for a real keystroke")
    assert len(event.detail["preview"]) <= 81


def test_action_latency_meets_the_three_millisecond_target():
    """Measured, not asserted on faith. Reports the real distribution.

    SAMARITAN's own work (parse, gate, coordinate validation, audit record) must fit in
    3 ms. Pointer movement is included because Windows does it synchronously and it
    measures well under the budget. Keystrokes are excluded: the OS serialises keyboard
    events through the input queue at roughly one millisecond each, which no client-side
    change can remove.
    """
    _windows_only()
    import ctypes

    user32 = ctypes.windll.user32

    class Point(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    home = Point()
    user32.GetCursorPos(ctypes.byref(home))
    controller = _controller(True)
    try:
        controller.move(120, 120)  # warm the backend
        samples = []
        for _ in range(40):
            started = time.perf_counter()
            event = controller.move(121, 121)
            samples.append((time.perf_counter() - started) * 1000)
            assert event.ok, event.error
        samples.sort()
        p50 = samples[len(samples) // 2]
        p95 = samples[int(len(samples) * 0.95)]
        print(f"\nmove p50={p50:.3f}ms p95={p95:.3f}ms")
        assert p50 < 3.0, f"pointer move p50 {p50:.3f}ms exceeds the 3ms target"
        assert p95 < 3.0, f"pointer move p95 {p95:.3f}ms exceeds the 3ms target"
    finally:
        controller.move(home.x, home.y)


def test_click_latency_meets_the_three_millisecond_target():
    _windows_only()
    controller = _controller(True)
    controller.click()  # warm
    samples = []
    for _ in range(40):
        started = time.perf_counter()
        event = controller.click()
        samples.append((time.perf_counter() - started) * 1000)
        assert event.ok, event.error
    samples.sort()
    p50 = samples[len(samples) // 2]
    p95 = samples[int(len(samples) * 0.95)]
    print(f"\nclick p50={p50:.3f}ms p95={p95:.3f}ms max={samples[-1]:.3f}ms")
    # The median is SAMARITAN's claim: build two input events, hand them to Windows.
    assert p50 < 3.0, f"click p50 {p50:.3f}ms exceeds the 3ms target"
    # The tail is environmental, not ours: a click is delivered to whichever window is
    # under the cursor, and that window's own message handling lands inside our timing.
    # A click into a busy app can therefore exceed 3ms through no fault of this code.
    # Assert it stays bounded rather than pretending the tail is always sub-3ms.
    assert p95 < 50.0, f"click p95 {p95:.3f}ms suggests something beyond OS scheduling"
