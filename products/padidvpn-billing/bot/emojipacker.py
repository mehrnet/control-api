"""Read the project's published avatar IDs without blocking bot dispatch."""
import asyncio
from contextlib import asynccontextmanager, suppress
import json
import logging
import os
import re
import time
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener


log = logging.getLogger(__name__)
ICON_ID = re.compile(r"[0-9]{1,20}", re.ASCII)
_icons = {}
_customer_urls = {}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AvatarCache:
    def __init__(self, get, group=None):
        self.get = get
        self.group = group
        self.revision = None
        self.resources = {}

    def refresh(self):
        query = "" if self.revision is None else f"?update_id={self.revision}"
        heartbeat = self.get("/v1/heartbeat" + query)
        if heartbeat["update_id"] == self.revision:
            return None
        inventory = self.get("/v1/packs")
        resources = {}
        avatars = {}
        if self.group:
            manifest = next((item for item in inventory["avatar_groups"] if item["name"] == self.group), None)
            if manifest and manifest["format"] == "emoji":
                path = "/v1/avatar-groups/" + quote(self.group, safe="")
                item = self._resource(path, manifest["update_id"])
                resources[path] = item
                avatars = item["avatars"]
        else:
            for pack in inventory["packs"]:
                if pack["format"] != "emoji":
                    continue
                path = "/v1/packs/" + quote(pack["pack_id"], safe="")
                item = self._resource(path, pack["update_id"])
                resources[path] = item
            # Descending update_id isn't enough for history sets once a follow-on
            # pack starts at 1. The API exposes which pack holds the current item.
            for item in sorted(resources.values(), key=lambda item: not item["keep_history"]):
                if item["active"]:
                    avatars[item["url"]] = item["emoji_id"]
        icons = {url: icon for url, icon in avatars.items()
                 if isinstance(icon, str) and ICON_ID.fullmatch(icon)}
        self.revision = inventory["update_id"]
        self.resources = resources
        return icons

    def _resource(self, path, update_id):
        cached = self.resources.get(path)
        if cached is not None and cached["update_id"] == update_id:
            return cached
        item = self.get(path)
        if item["update_id"] != update_id:
            raise ValueError("EmojiPacker inventory changed during refresh")
        return item


def apply(snapshot):
    icons, customer_urls = _icons, _customer_urls
    for customer in snapshot["customers"]:
        url = customer_urls.get(customer["id"])
        if url is None:
            continue
        customer["avatar_managed"] = True
        icon = icons.get(url)
        if icon:
            customer["icon_custom_emoji_id"] = icon
        else:
            customer.pop("icon_custom_emoji_id", None)
    return snapshot


@asynccontextmanager
async def running():
    global _customer_urls, _icons
    base = os.environ.get("PANELOWNERS_EMOJIPACKER_URL", "").rstrip("/")
    key = os.environ.get("PANELOWNERS_EMOJIPACKER_KEY")
    mapping = json.loads(os.environ.get("PANELOWNERS_EMOJIPACKER_AVATARS_JSON", "{}"))
    _customer_urls = {account: url.lower().rstrip("/") for account, url in mapping.items()}
    if not base or not key:
        yield
        return
    opener = build_opener(NoRedirect)

    def get(path):
        request = Request(base + path, headers={"Authorization": "Bearer " + key})
        with opener.open(request, timeout=5) as response:
            return json.load(response)

    cache = AvatarCache(get, os.environ.get("PANELOWNERS_EMOJIPACKER_GROUP"))

    async def poll():
        global _icons
        last_error = None
        while True:
            started = time.monotonic()
            try:
                value = await asyncio.to_thread(cache.refresh)
                if value is not None:
                    _icons = value
                last_error = None
            except Exception as exc:
                error = type(exc).__name__
                if error != last_error:
                    log.warning("EmojiPacker refresh deferred (%s)", error)
                last_error = error
            await asyncio.sleep(max(0, 10 - (time.monotonic() - started)))

    task = asyncio.create_task(poll())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
