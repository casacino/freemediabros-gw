"""Freemediabros — interface entry point (called by Freemediabros Launcher)."""

import appui

from ..core import log
from ..core.context import AppContext
from . import views
from .controller import Controller

_TIMER = None


def build(boot_ok=None, safe_mode=False):
    ctx = AppContext()
    controller = Controller(ctx, on_first_render=boot_ok)
    if safe_mode:
        controller.state.batch_update(sheet="recovery", toast="Modo seguro: revisa Freemediabros Recovery.")
    return ctx, controller


def main(boot_ok=None, safe_mode=False, presentation="fullscreen_with_close"):
    global _TIMER
    ctx, c = build(boot_ok, safe_mode)
    if not safe_mode:
        c.handle_launch_request()
        c.background_checks()
    _TIMER = appui.Timer(interval=60.0, repeats=True, action=c.tick)
    _TIMER.start()
    log.info("ui", "starting interface", safe_mode=safe_mode)
    try:
        appui.run(lambda: views.body(c), state=c.state, presentation=presentation)
    finally:
        try:
            _TIMER.stop()
        except Exception:
            pass
        if ctx.settings.get("privacy.close_private_on_exit", True):
            ctx.tabs.close_private()
