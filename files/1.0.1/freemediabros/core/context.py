"""Freemediabros Core — service container created once at start-up."""

from . import log
from .settings import Settings


class AppContext:
    def __init__(self):
        from ..browser.model import Bookmarks, Downloads, History, SitePrefs, Tabs
        from ..connect.service import ConnectService
        from ..licensing.manager import LicenseManager
        from ..social_hub.hub import SocialHub
        from ..updater.center import UpdateCenter

        self.settings = Settings()
        self.licenses = LicenseManager()
        self.connect = ConnectService()
        self.social = SocialHub()
        self.tabs = Tabs()
        self.bookmarks = Bookmarks()
        self.history = History()
        self.downloads = Downloads()
        self.sites = SitePrefs()
        self.updates = UpdateCenter(self.settings, self.licenses)
        log.info("core", "context ready")

    def search_template(self):
        engines = dict(self.settings.get("search_engines", {}))
        engines.update(self.settings.get("search_engines_extra", {}) or {})
        key = self.settings.get("browser.search_engine", "duckduckgo")
        if key == "custom":
            return self.settings.get("browser.custom_search", "") or engines["duckduckgo"]["template"]
        return (engines.get(key) or engines.get("duckduckgo"))["template"]
