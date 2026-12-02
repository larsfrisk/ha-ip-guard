"""Sidebar status page for IP Guard (admin only)."""
from __future__ import annotations

from pathlib import Path

import voluptuous as vol

from homeassistant.components import frontend, panel_custom, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.core import HomeAssistant, callback

DOMAIN = "ip_guard"
PANEL_PATH = "ip-guard"
JS_URL = "/ip_guard_static/panel.js"


@websocket_api.websocket_command({vol.Required("type"): "ip_guard/status"})
@websocket_api.require_admin
@callback
def ws_status(hass: HomeAssistant, connection, msg):
    if DOMAIN not in hass.data:
        connection.send_error(msg["id"], "not_loaded", "IP Guard är inte laddad")
        return
    _, data = hass.data[DOMAIN]
    manager = hass.http.app.get(KEY_BAN_MANAGER)
    banned = []
    if manager is not None:
        banned = [
            {"ip": str(ip), "at": ban.banned_at.isoformat()}
            for ip, ban in manager.ip_bans_lookup.items()
        ]
    connection.send_result(
        msg["id"],
        {
            "pending": [{"ip": ip, **item} for ip, item in data["pending"].items()],
            "ignored": data["ignored"],
            "trusted": data["trusted"],
            "banned": banned,
            "ban_enabled": manager is not None,
        },
    )


async def async_setup_panel(hass: HomeAssistant) -> None:
    """Register things that can only be registered once per run."""
    websocket_api.async_register_command(hass, ws_status)
    await hass.http.async_register_static_paths(
        [StaticPathConfig(JS_URL, str(Path(__file__).parent / "frontend/panel.js"), False)]
    )


async def async_add_panel(hass: HomeAssistant) -> None:
    await panel_custom.async_register_panel(
        hass,
        frontend_url_path=PANEL_PATH,
        webcomponent_name="ip-guard-panel",
        module_url=f"{JS_URL}?v=0.3.0",
        sidebar_title="IP Guard",
        sidebar_icon="mdi:shield-lock",
        require_admin=True,
    )


def remove_panel(hass: HomeAssistant) -> None:
    frontend.async_remove_panel(hass, PANEL_PATH)
