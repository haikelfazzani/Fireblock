"""Cross-platform OS adapter factory."""

import platform

from .base import PlatformAdapter
from .linux import LinuxAdapter
from .windows import WindowsAdapter


def get_platform_adapter(os_override: str | None = None) -> PlatformAdapter:
    """Return the appropriate PlatformAdapter for the current (or overridden) OS."""
    target = (os_override or platform.system()).strip().lower()
    if target == "windows":
        return WindowsAdapter()
    if target == "linux":
        return LinuxAdapter()
    raise NotImplementedError(
        f"Unsupported OS '{os_override or platform.system()}'. Fireblock supports Linux and Windows."
    )


__all__ = ["PlatformAdapter", "LinuxAdapter", "WindowsAdapter", "get_platform_adapter"]
