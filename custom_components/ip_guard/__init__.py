"""IP Guard: suggest suspicious IPs daily and let the user decide."""
from __future__ import annotations

import logging
import re
import socket
from ipaddress import ip_address, ip_network
from time import monotonic

import voluptuous as vol

from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Event, HomeAssistant, ServiceCall, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_track_time_change
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .panel import async_add_panel, async_setup_panel, remove_panel

DOMAIN = "ip_guard"
_LOGGER = logging.getLogger(__name__)
BAN_LOGGER = "homeassistant.components.http.ban"
PATTERN = re.compile(
    r"invalid authentication from (\S+) \(([0-9a-fA-F.:]+)\)\."
    r"(?: Requested URL: '([^']*)')?"
)
MAX_PENDING = 200
MAX_NOTIFY = 5
MAX_INSTANT_PER_HOUR = 5

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


class _Capture(logging.Handler):
    def __init__(self, hass, record_attempt):
        super().__init__(logging.WARNING)
        self.hass = hass
        self.record_attempt = record_attempt

    def emit(self, record):
        match = PATTERN.search(record.getMessage())
        if match:
            self.hass.loop.call_soon_threadsafe(self.record_attempt, *match.groups())


async def async_setup(hass: HomeAssistant, config) -> bool:
    await async_setup_panel(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    conf = {**entry.data, **entry.options}
    notify = conf["notify_service"].removeprefix("notify.")
    store = Store(hass, 1, DOMAIN)
    data = await store.async_load() or {"pending": {}, "ignored": [], "trusted": []}
    networks = [ip_network(n, strict=False) for n in conf.get("trusted_networks", [])]

    def save():
        store.async_delay_save(lambda: data, 5)

    def is_safe(addr) -> bool:
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or str(addr) in data["trusted"]
            or any(addr in net for net in networks)
        )

    sent: list[float] = []

    @callback
    def record_attempt(host, ip, url):
        try:
            addr = ip_address(ip)
        except ValueError:
            return
        key = str(addr)
        if is_safe(addr) or key in data["ignored"]:
            return
        pending = data["pending"]
        is_new = key not in pending
        if key not in pending and len(pending) >= MAX_PENDING:
            pending.pop(next(iter(pending)))
        item = pending.setdefault(key, {"count": 0, "paths": [], "host": host})
        item["count"] += 1
        item["last"] = dt_util.now().isoformat(timespec="minutes")
        # Query string is dropped: it can hold tokens.
        path = (url or "").split("?")[0][:80]
        if path and path not in item["paths"] and len(item["paths"]) < 5:
            item["paths"].append(path)
        save()
        if is_new and conf.get("instant", True):
            now = monotonic()
            sent[:] = [t for t in sent if now - t < 3600]
            # Above the limit the address just waits for the daily report.
            if len(sent) < MAX_INSTANT_PER_HOUR:
                sent.append(now)
                entry.async_create_task(hass, notify_ip(key, item))

    async def report(_=None):
        top = sorted(data["pending"].items(), key=lambda kv: -kv[1]["count"])
        for ip, item in top[:MAX_NOTIFY]:
            await notify_ip(ip, item)

    async def notify_ip(ip, item):
        host = item["host"]
        if host == ip:
            try:
                host = (await hass.async_add_executor_job(socket.gethostbyaddr, ip))[0]
            except OSError:
                host = "okänt namn"
        await hass.services.async_call(
            "notify",
            notify,
            {
                "title": f"Misstänkt IP: {ip}",
                "message": (
                    f"{host}\n{item['count']} försök, senast {item['last']}\n"
                    + ", ".join(item["paths"])
                ),
                "data": {
                    "tag": f"ip_guard_{ip}",
                    "actions": [
                        {
                            "action": f"IPG|ban|{ip}",
                            "title": "Spärra",
                            "destructive": True,
                            "authenticationRequired": True,
                        },
                        {"action": f"IPG|ignore|{ip}", "title": "Ignorera"},
                        {
                            "action": f"IPG|trust|{ip}",
                            "title": "Lita på",
                            "authenticationRequired": True,
                        },
                    ],
                },
            },
        )

    async def decide(action: str, ip: str):
        try:
            addr = ip_address(ip)
        except ValueError as err:
            raise HomeAssistantError(f"Ogiltig IP: {ip}") from err
        key = str(addr)
        if action == "ban":
            if is_safe(addr):
                raise HomeAssistantError(f"{key} är betrodd eller lokal, spärras inte")
            manager = hass.http.app.get(KEY_BAN_MANAGER)
            if manager is None:
                raise HomeAssistantError("ip_ban_enabled är avstängt")
            await manager.async_add_ban(addr)
        elif action == "forget":
            for name in ("ignored", "trusted"):
                if key in data[name]:
                    data[name].remove(key)
        else:
            target = data["trusted" if action == "trust" else "ignored"]
            if key not in target:
                target.append(key)
        data["pending"].pop(key, None)
        save()
        _LOGGER.warning("IP Guard: %s %s", action, key)

    @callback
    def on_action(event: Event):
        parts = str(event.data.get("action", "")).split("|")
        if len(parts) == 3 and parts[0] == "IPG" and parts[1] in ("ban", "ignore", "trust"):
            hass.async_create_task(decide(parts[1], parts[2]))

    async def handle_service(call: ServiceCall):
        await decide(call.service, call.data["ip"])

    for name in ("ban", "ignore", "trust", "forget"):
        hass.services.async_register(
            DOMAIN, name, handle_service, vol.Schema({vol.Required("ip"): cv.string})
        )
    hass.services.async_register(DOMAIN, "report", report)

    capture = _Capture(hass, record_attempt)
    logger = logging.getLogger(BAN_LOGGER)
    logger.addHandler(capture)
    entry.async_on_unload(lambda: logger.removeHandler(capture))
    entry.async_on_unload(
        hass.bus.async_listen("mobile_app_notification_action", on_action)
    )
    at = cv.time(conf["time"])
    entry.async_on_unload(
        async_track_time_change(
            hass, report, hour=at.hour, minute=at.minute, second=at.second
        )
    )
    entry.async_on_unload(entry.add_update_listener(_async_reload))
    hass.data[DOMAIN] = (store, data)
    await async_add_panel(hass)
    return True


async def _async_reload(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    remove_panel(hass)
    for name in ("ban", "ignore", "trust", "forget", "report"):
        hass.services.async_remove(DOMAIN, name)
    # Flush now so a reload does not read stale data.
    store, data = hass.data.pop(DOMAIN)
    await store.async_save(data)
    return True
