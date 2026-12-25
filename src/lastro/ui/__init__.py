"""Local stdlib web UI package for Lastro (`lastro ui`)."""

from lastro.ui.desktop import is_desktop_available, run_ui_desktop
from lastro.ui.server import (
    LastroUIServer,
    UIServerConfig,
    WindowControlCallbacks,
    create_ui_server,
    run_ui_server,
)

__all__ = [
    "LastroUIServer",
    "UIServerConfig",
    "WindowControlCallbacks",
    "create_ui_server",
    "is_desktop_available",
    "run_ui_desktop",
    "run_ui_server",
]
