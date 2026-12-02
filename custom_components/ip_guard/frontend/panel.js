// All values are set with textContent: host names and paths are attacker controlled.
const el = (tag, text, parent) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (parent) parent.appendChild(node);
  return node;
};

class IpGuardPanel extends HTMLElement {
  set hass(hass) {
    this._hass = hass;
    if (!this._timer && this.isConnected) this._start();
  }

  connectedCallback() {
    if (this._hass && !this._timer) this._start();
  }

  disconnectedCallback() {
    clearInterval(this._timer);
    this._timer = undefined;
  }

  _start() {
    this._timer = setInterval(() => this._load(), 30000);
    this._load();
  }

  async _load() {
    try {
      this._render(await this._hass.callWS({ type: "ip_guard/status" }));
    } catch (err) {
      this.textContent = `Kunde inte läsa status: ${err.message}`;
    }
  }

  async _call(service, data = {}) {
    try {
      await this._hass.callService("ip_guard", service, data);
    } catch (err) {
      alert(err.message);
    }
    await this._load();
  }

  _button(parent, label, onClick) {
    const button = el("button", label, parent);
    button.addEventListener("click", onClick);
  }

  _table(root, title, headers, rows) {
    const card = el("section", undefined, root);
    el("h2", `${title} (${rows.length})`, card);
    if (!rows.length) return el("p", "Inga.", card);
    const table = el("table", undefined, card);
    const head = el("tr", undefined, table);
    headers.forEach((h) => el("th", h, head));
    rows.forEach(({ cells, actions }) => {
      const tr = el("tr", undefined, table);
      cells.forEach((c) => el("td", c, tr));
      if (actions) {
        const td = el("td", undefined, tr);
        actions.forEach(([label, fn]) => this._button(td, label, fn));
      }
    });
  }

  _render(s) {
    this.textContent = "";
    el("style", `
      ip-guard-panel { display:block; height:100%; overflow:auto; padding:16px;
        box-sizing:border-box; color:var(--primary-text-color);
        background:var(--primary-background-color); }
      ip-guard-panel section { background:var(--card-background-color); padding:12px;
        margin-bottom:16px; border-radius:12px; overflow-x:auto; }
      ip-guard-panel th, ip-guard-panel td { text-align:left; padding:4px 10px; }
      ip-guard-panel button { margin-right:6px; padding:6px 10px; cursor:pointer; }
    `, this);
    el("h1", "IP Guard", this);
    if (!s.ban_enabled) el("p", "Varning: ip_ban_enabled är avstängt.", this);
    this._button(this, "Skicka rapport nu", () => this._call("report"));
    this._button(this, "Uppdatera", () => this._load());

    this._table(this, "Väntar på beslut", ["IP", "Namn", "Försök", "Senast", "Sökvägar", ""],
      s.pending.map((p) => ({
        cells: [p.ip, p.host, String(p.count), p.last, p.paths.join(", ")],
        actions: [
          ["Spärra", () => confirm(`Spärra ${p.ip}?`) && this._call("ban", { ip: p.ip })],
          ["Ignorera", () => this._call("ignore", { ip: p.ip })],
          ["Lita på", () => this._call("trust", { ip: p.ip })],
        ],
      })));
    this._table(this, "Spärrade", ["IP", "Spärrad"],
      s.banned.map((b) => ({ cells: [b.ip, new Date(b.at).toLocaleString()] })));
    el("p", "Häv en spärr genom att ta bort adressen i ip_bans.yaml och starta om.", this);
    for (const [key, title] of [["trusted", "Betrodda via knapp"], ["ignored", "Ignorerade"]]) {
      this._table(this, title, ["IP", ""], s[key].map((ip) => ({
        cells: [ip],
        actions: [["Ta bort", () => this._call("forget", { ip })]],
      })));
    }
  }
}

customElements.define("ip-guard-panel", IpGuardPanel);
