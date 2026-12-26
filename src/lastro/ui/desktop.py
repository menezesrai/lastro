"""Optional native frameless desktop window runner for `lastro ui` via `pywebview`."""

from __future__ import annotations

import ctypes
import importlib
import inspect
import os
import sys
import threading
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Protocol, cast

from lastro.ui.assets import open_static_asset_path
from lastro.ui.server import (
    UIServerConfig,
    WindowControlCallbacks,
    create_ui_server,
    run_ui_server,
)

_DEFAULT_WINDOW_WIDTH = 1160
_DEFAULT_WINDOW_HEIGHT = 740
_DEFAULT_MIN_SIZE: tuple[int, int] = (860, 560)
_BACKGROUND_COLOR = "#111214"
_WINDOW_TITLE = "Lastro"
_APP_USER_MODEL_ID = "Lastro.Desktop"

_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_WM_SETICON = 0x0080
_ICON_SMALL = 0
_ICON_BIG = 1


class _WebviewEvent(Protocol):
    def __iadd__(self, item: Callable[[], object]) -> _WebviewEvent: ...


class _WebviewEvents(Protocol):
    maximized: _WebviewEvent
    restored: _WebviewEvent


class _WebviewWindow(Protocol):
    events: _WebviewEvents

    def minimize(self) -> None: ...

    def maximize(self) -> None: ...

    def restore(self) -> None: ...

    def destroy(self) -> None: ...


class _WebviewModule(Protocol):
    def create_window(
        self,
        title: str,
        url: str | None = ...,
        *,
        width: int = ...,
        height: int = ...,
        min_size: tuple[int, int] = ...,
        resizable: bool = ...,
        frameless: bool = ...,
        easy_drag: bool = ...,
        shadow: bool = ...,
        background_color: str = ...,
        text_select: bool = ...,
    ) -> _WebviewWindow | None: ...

    def start(
        self,
        *,
        gui: str | None = ...,
        debug: bool = ...,
        private_mode: bool = ...,
        icon: str | None = ...,
    ) -> None: ...


def _load_webview_module() -> _WebviewModule | None:
    """Lazily import `webview` (`pywebview`) without making it a core runtime dependency."""
    try:
        module = importlib.import_module("webview")
    except ImportError:
        return None
    if not callable(getattr(module, "create_window", None)) or not callable(
        getattr(module, "start", None)
    ):
        return None
    return cast(_WebviewModule, module)


def is_desktop_available() -> bool:
    """Return True when the optional `pywebview` desktop runtime can be imported."""
    return _load_webview_module() is not None


def _supports_explicit_kwarg(func: object, kwarg_name: str) -> bool:
    if not callable(func):
        return False
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return False
    param = sig.parameters.get(kwarg_name)
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _is_windows() -> bool:
    return sys.platform == "win32"


def _set_windows_app_user_model_id() -> None:
    """Associate the desktop process with its own taskbar identity on Windows."""
    if not _is_windows():
        return
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return
    try:
        shell32 = windll.shell32
        fn = shell32.SetCurrentProcessExplicitAppUserModelID
        fn.argtypes = [ctypes.c_wchar_p]
        fn.restype = ctypes.c_long
        fn(_APP_USER_MODEL_ID)
    except Exception:
        return


def _extract_native_hwnd(window: object, title: str) -> int | None:
    native = getattr(window, "native", None)
    if native is not None:
        handle = getattr(native, "Handle", None)
        if handle is not None:
            to_int64 = getattr(handle, "ToInt64", None)
            try:
                hwnd = int(to_int64()) if callable(to_int64) else int(handle)
                if hwnd > 0:
                    return hwnd
            except (TypeError, ValueError):
                pass

    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    try:
        user32 = windll.user32
        find_window = user32.FindWindowW
        find_window.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
        find_window.restype = ctypes.c_void_p
        hwnd_raw = find_window(None, title)
        if not hwnd_raw:
            return None
        pid = ctypes.c_ulong(0)
        get_pid = user32.GetWindowThreadProcessId
        get_pid.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        get_pid.restype = ctypes.c_ulong
        get_pid(ctypes.c_void_p(int(hwnd_raw)), ctypes.byref(pid))
        if pid.value == os.getpid():
            return int(hwnd_raw)
    except Exception:
        return None
    return None


class _Win32IconHelper:
    """Applies `lastro.ico` via Win32 `LoadImageW` + `WM_SETICON` and frees handles on exit."""

    def __init__(self, icon_path: Path | None) -> None:
        self._icon_path = icon_path
        self._lock = threading.Lock()
        self._handles: list[int] = []

    def apply(self, window: object) -> bool:
        if not _is_windows() or self._icon_path is None or not self._icon_path.is_file():
            return False
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return False
        hwnd = _extract_native_hwnd(window, _WINDOW_TITLE)
        if hwnd is None:
            return False
        try:
            user32 = windll.user32
            load_image = user32.LoadImageW
            load_image.argtypes = [
                ctypes.c_void_p,
                ctypes.c_wchar_p,
                ctypes.c_uint,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
            ]
            load_image.restype = ctypes.c_void_p

            send_message = user32.SendMessageW
            send_message.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_size_t,
                ctypes.c_ssize_t,
            ]
            send_message.restype = ctypes.c_ssize_t

            icon_str = str(self._icon_path)
            hicon_big = load_image(None, icon_str, _IMAGE_ICON, 32, 32, _LR_LOADFROMFILE)
            if hicon_big:
                with self._lock:
                    self._handles.append(int(hicon_big))

            hicon_small = load_image(None, icon_str, _IMAGE_ICON, 16, 16, _LR_LOADFROMFILE)
            if hicon_small:
                with self._lock:
                    self._handles.append(int(hicon_small))

            applied = False
            if hicon_big:
                send_message(
                    ctypes.c_void_p(hwnd),
                    _WM_SETICON,
                    _ICON_BIG,
                    int(hicon_big),
                )
                applied = True
            if hicon_small:
                send_message(
                    ctypes.c_void_p(hwnd),
                    _WM_SETICON,
                    _ICON_SMALL,
                    int(hicon_small),
                )
                applied = True
            return applied
        except Exception:
            return False

    def cleanup(self) -> None:
        if not _is_windows():
            return
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return
        with self._lock:
            handles = list(self._handles)
            self._handles.clear()
        if not handles:
            return
        try:
            destroy_icon = windll.user32.DestroyIcon
            destroy_icon.argtypes = [ctypes.c_void_p]
            destroy_icon.restype = ctypes.c_int
            for handle in handles:
                destroy_icon(ctypes.c_void_p(handle))
        except Exception:
            return


class _WindowController:
    """Thread-safe bridge from `/api/window/*` HTTP routes to a native `pywebview` window."""

    def __init__(self, window: _WebviewWindow) -> None:
        self._window = window
        self._lock = threading.Lock()
        self._maximized = False
        self._closing = False

        events: object = getattr(window, "events", None)
        if events is not None:
            maximized_ev = getattr(events, "maximized", None)
            restored_ev = getattr(events, "restored", None)
            if maximized_ev is not None and hasattr(maximized_ev, "__iadd__"):
                maximized_ev += self._mark_maximized
            if restored_ev is not None and hasattr(restored_ev, "__iadd__"):
                restored_ev += self._mark_restored

    def _mark_maximized(self) -> None:
        with self._lock:
            self._maximized = True

    def _mark_restored(self) -> None:
        with self._lock:
            self._maximized = False

    def minimize(self) -> None:
        self._window.minimize()

    def toggle_maximize(self) -> bool:
        with self._lock:
            target = not self._maximized
            self._maximized = target
        if target:
            self._window.maximize()
        else:
            self._window.restore()
        return target

    def close(self) -> None:
        with self._lock:
            if self._closing:
                return
            self._closing = True
        # Trigger window destruction on a tiny daemon thread so the HTTP 200
        # response completes immediately without blocking on the GUI thread.
        threading.Thread(
            target=self._window.destroy,
            name="lastro-window-close",
            daemon=True,
        ).start()

    def to_callbacks(self) -> WindowControlCallbacks:
        return WindowControlCallbacks(
            on_minimize=self.minimize,
            on_toggle_maximize=self.toggle_maximize,
            on_close=self.close,
        )


def run_ui_desktop(
    config: UIServerConfig | None = None,
    *,
    on_ready: Callable[[str], None] | None = None,
    on_fallback: Callable[[str], None] | None = None,
    fallback_to_browser: bool = True,
) -> bool:
    """Launch `lastro ui` inside a native frameless desktop window when `pywebview` is installed.

    Returns True when the native desktop window ran, or False when `pywebview` is unavailable
    (automatically falling back to the default web browser if `fallback_to_browser=True`).
    """
    base_cfg = UIServerConfig() if config is None else config
    if not isinstance(base_cfg, UIServerConfig):
        raise TypeError(f"config must be UIServerConfig | None, got {type(base_cfg).__name__}")

    webview_mod = _load_webview_module()
    if webview_mod is None:
        if on_fallback is not None:
            on_fallback(
                "Modo desktop nativo indisponível (instale `lastro[desktop]` / `pywebview`). "
                "Abrindo no navegador padrão."
            )
        if fallback_to_browser:
            browser_cfg = replace(
                base_cfg,
                window_controls=False,
                window_callbacks=None,
                allow_shutdown=True,
            )
            run_ui_server(
                config=browser_cfg,
                open_browser=True,
                on_ready=on_ready,
            )
        return False

    _set_windows_app_user_model_id()

    desktop_cfg = replace(base_cfg, window_controls=True)
    server = create_ui_server(config=desktop_cfg)
    icon_helper: _Win32IconHelper | None = None
    startup_failed = False
    try:
        with open_static_asset_path("lastro.ico") as icon_path:
            resolved_icon = icon_path if icon_path.is_file() else None
            icon_helper = _Win32IconHelper(resolved_icon)

            server.start_background()
            url = server.url
            if on_ready is not None:
                on_ready(url)

            window = webview_mod.create_window(
                _WINDOW_TITLE,
                url,
                width=_DEFAULT_WINDOW_WIDTH,
                height=_DEFAULT_WINDOW_HEIGHT,
                min_size=_DEFAULT_MIN_SIZE,
                resizable=True,
                frameless=True,
                easy_drag=False,
                shadow=True,
                background_color=_BACKGROUND_COLOR,
                text_select=True,
            )
            if window is None:
                raise RuntimeError("Falha ao criar a janela nativa do Lastro.")

            controller = _WindowController(window)
            server.set_window_callbacks(controller.to_callbacks())

            events: object = getattr(window, "events", None)
            shown_ev = getattr(events, "shown", None) if events is not None else None
            if shown_ev is not None and hasattr(shown_ev, "__iadd__"):
                helper_ref = icon_helper
                win_ref = window
                shown_ev += lambda: helper_ref.apply(win_ref)

            gui_backend = "edgechromium" if _is_windows() else None
            if resolved_icon is not None and _supports_explicit_kwarg(
                webview_mod.start, "icon"
            ):
                webview_mod.start(
                    gui=gui_backend,
                    debug=False,
                    private_mode=True,
                    icon=str(resolved_icon),
                )
            else:
                webview_mod.start(
                    gui=gui_backend,
                    debug=False,
                    private_mode=True,
                )
    except KeyboardInterrupt:
        pass
    except Exception:
        startup_failed = True
    finally:
        if icon_helper is not None:
            icon_helper.cleanup()
        server.close()

    if startup_failed:
        if on_fallback is not None:
            on_fallback(
                "Não foi possível iniciar a janela nativa do Lastro. "
                "Abrindo no navegador padrão."
            )
        if fallback_to_browser:
            browser_cfg = replace(
                base_cfg,
                window_controls=False,
                window_callbacks=None,
                allow_shutdown=True,
            )
            run_ui_server(
                config=browser_cfg,
                open_browser=True,
                on_ready=on_ready,
            )
        return False

    return True


__all__ = [
    "is_desktop_available",
    "run_ui_desktop",
]
