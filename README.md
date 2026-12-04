# IP Guard

Home Assistant-integration som samlar IP-adresser med misslyckad inloggning och
en gång om dagen skickar dem till mobilen: **Spärra**, **Ignorera** eller **Lita på**.

## Installation
1. HACS → ⋮ → Custom repositories → lägg till detta repo som *Integration*.
2. Installera IP Guard.
3. Starta om Home Assistant.
4. Inställningar → Enheter och tjänster → Lägg till integration → **IP Guard**.

Ändra senare via **Konfigurera** på integrationen.

## Notiser
Ny adress ger en notis direkt (högst 5 per timme, kan stängas av). Dessutom en daglig rapport.

## Statussida
**IP Guard** i sidomenyn (endast administratörer).

## Tjänster
`ip_guard.report`, `ip_guard.ban`, `ip_guard.ignore`, `ip_guard.trust`, `ip_guard.forget`

## Begränsningar
- Otestad i en riktig Home Assistant.
- Använder en intern funktion i HA (`http.ban`) som kan ändras vid uppdatering.
- Förfrågningar som stoppas av säkerhetsfiltret saknar IP och kommer inte med.
- HA:s automatiska spärr (`ip_ban_enabled`) måste vara på.
