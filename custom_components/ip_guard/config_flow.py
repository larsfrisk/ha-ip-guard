"""UI setup and options for IP Guard."""
from __future__ import annotations

from ipaddress import ip_network

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import selector

DOMAIN = "ip_guard"


def _schema(hass, current):
    services = sorted(
        s for s in hass.services.async_services().get("notify", {})
        if s.startswith("mobile_app_")
    )
    return vol.Schema(
        {
            vol.Required(
                "notify_service",
                description={"suggested_value": current.get("notify_service")},
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(options=services, custom_value=True)
            ),
            vol.Required("instant", default=current.get("instant", True)):
                selector.BooleanSelector(),
            vol.Required("time", default=current.get("time", "18:00:00")):
                selector.TimeSelector(),
            vol.Optional(
                "trusted_networks",
                description={"suggested_value": current.get("trusted_networks", [])},
            ): selector.TextSelector(selector.TextSelectorConfig(multiple=True)),
        }
    )


def _clean(user_input):
    """Validate input. Return (data, errors)."""
    try:
        nets = [
            str(ip_network(n.strip(), strict=False))
            for n in user_input.get("trusted_networks", [])
            if n.strip()
        ]
    except ValueError:
        return None, {"trusted_networks": "invalid_network"}
    notify = user_input["notify_service"].removeprefix("notify.")
    return {**user_input, "notify_service": notify, "trusted_networks": nets}, {}


class IpGuardConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        errors = {}
        if user_input is not None:
            data, errors = _clean(user_input)
            if not errors:
                return self.async_create_entry(title="IP Guard", data=data)
        return self.async_show_form(
            step_id="user",
            data_schema=_schema(self.hass, user_input or {}),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return IpGuardOptionsFlow()


class IpGuardOptionsFlow(config_entries.OptionsFlow):
    async def async_step_init(self, user_input=None):
        errors = {}
        if user_input is not None:
            data, errors = _clean(user_input)
            if not errors:
                return self.async_create_entry(data=data)
        current = user_input or {**self.config_entry.data, **self.config_entry.options}
        return self.async_show_form(
            step_id="init", data_schema=_schema(self.hass, current), errors=errors
        )
