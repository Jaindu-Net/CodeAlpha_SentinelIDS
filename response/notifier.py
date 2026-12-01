"""Windows desktop toast notifications for MEDIUM+ severity alerts."""

from __future__ import annotations

from core.logging_utils import get_logger

logger = get_logger("sentinel.response.notifier")


def send_desktop_notification(title: str, message: str, enabled: bool = True) -> bool:
    """Display a non-blocking Windows toast notification with safe fallback."""
    if not enabled:
        return False
    try:
        from winotify import Notification

        toast = Notification(
            app_id="SentinelIDS",
            title=title[:120],
            msg=message[:240],
        )
        toast.show()
        return True
    except Exception as exc:
        logger.debug("Desktop toast unavailable (%s); continuing.", exc)
        return False
