from __future__ import annotations

import logging
import platform
import shutil
import subprocess
from collections.abc import Callable

logger = logging.getLogger("sitrails")

NOTIFICATION_TIMEOUT_SECONDS = 5.0
NOTIFY_AT_SEVERITY = "high"

AlertNotifier = Callable[[str, str], None]


def _apple_script_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _powershell_string(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def desktop_notifier(title: str, message: str) -> None:
    """Deliver one best-effort desktop notification and never raise."""
    try:
        system = platform.system()
        if system == "Linux":
            executable = shutil.which("notify-send")
            if executable is None:
                return
            subprocess.run(
                [executable, title, message],
                capture_output=True,
                check=False,
                timeout=NOTIFICATION_TIMEOUT_SECONDS,
            )
        elif system == "Darwin":
            script = (
                f"display notification {_apple_script_string(message)} "
                f"with title {_apple_script_string(title)}"
            )
            subprocess.run(
                ["osascript", "-e", script],
                capture_output=True,
                check=False,
                timeout=NOTIFICATION_TIMEOUT_SECONDS,
            )
        elif system == "Windows":
            script = (
                "[void][Windows.UI.Notifications.ToastNotificationManager,"
                " Windows.UI.Notifications, ContentType=WindowsRuntime]; "
                "$template = [Windows.UI.Notifications.ToastNotificationManager]"
                "::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]"
                "::ToastText02); "
                "$texts = $template.GetElementsByTagName('text'); "
                "$texts.Item(0).AppendChild($template.CreateTextNode("
                f"{_powershell_string(title)})) | Out-Null; "
                "$texts.Item(1).AppendChild($template.CreateTextNode("
                f"{_powershell_string(message)})) | Out-Null; "
                "$toast = New-Object Windows.UI.Notifications.ToastNotification($template); "
                "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
                f"{_powershell_string(title)})"
                ".Show($toast)"
            )
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                check=False,
                timeout=NOTIFICATION_TIMEOUT_SECONDS,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    except Exception:
        logger.debug("Desktop notification was skipped", exc_info=True)