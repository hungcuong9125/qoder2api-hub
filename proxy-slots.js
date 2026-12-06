/* request(path, {method, body}) => Promise<parsed JSON>; adapter owns panel token.
 * Never put credentials into URLs. Adapter must not log/cache request bodies.
 */
(function () {
  'use strict';
  const BASE = '/api/proxy-slots';
  function mount(container, {request}) {
    if (!container || typeof request !== 'function') throw new TypeError('mount');
    let revision = 0;
    const node = (tag, text, parent) => {
      const el = document.createElement(tag);
      if (text !== undefined) el.textContent = text;
      if (parent) parent.appendChild(el);
      return el;
    };
    const button = (text, parent, fn) => {
      const b = node('button', text, parent); b.type = 'button';
      b.addEventListener('click', fn); return b;
    };
    const input = (label, parent, type = 'text') => {
      const wrap = node('label', label + ' ', parent);
      const el = node('input', undefined, wrap); el.type = type;
      el.maxLength = 200; el.autocomplete = 'off'; return el;
    };
    const select = (label, values, parent) => {
      const wrap = node('label', label + ' ', parent);
      const el = node('select', undefined, wrap);
      values.forEach(([value, text]) => { const o = node('option', text, el); o.value = value; });
      return el;
    };
    container.replaceChildren();
    container.className = 'ps-manager';
    const heading = node('h3', 'Proxy slots', container);
    heading.className = 'ps-heading';
    const notes = node('details', undefined, container);
    node('summary', 'Integration preview · Security notes', notes);
    node('p', 'INTEGRATION PREVIEW — release review pending. Account and gateway login routes are wired; this is not OS-wide traffic isolation. Browser OAuth approval uses the browser connection. Shared slots do not guarantee unique IPs. Disabling prevents new admissions, not already-open streams. HTTP proxy authentication is unencrypted on the proxy leg.', notes);
    const status = node('div', '', container);
    status.className = 'ps-status'; status.hidden = true;
    status.setAttribute && status.setAttribute('role', 'status');
    const notify = (text, ok = false) => { status.hidden = false; status.className = 'ps-status ' + (ok ? 'ps-success' : 'ps-error'); status.textContent = text; };
    const showProbe = result => {
      const info = result.info || {};
      notify(result.ok ? 'Proxy reachable · IP: ' + (info.ip_address || 'Unavailable') + ' · Region: ' + (info.region || 'Unavailable') + ' · Country: ' + (info.country || 'Unavailable') : 'Connection probe failed; no direct fallback.', !!result.ok);
    };
    const list = node('div', undefined, container);
    const editor = node('div', undefined, container);
    const routes = node('div', undefined, container);
    routes.className = 'ps-binding';
    node('h3', 'Account binding', routes);
    const uid = select('Account', [], routes);
    const mode = select('Route', [['direct','No proxy (Direct)'],['slot','Proxy slot']], routes);
    const slot = select('Slot', [], routes);
    let accounts = [];
    const accountStatus = node('p', '', routes); accountStatus.className = 'ps-saved';
    const chooseAccount = () => {
      const account = accounts.find(a => a.uid === uid.value);
      const binding = account && account.egress;
      mode.value = binding && binding.mode === 'slot' ? 'slot' : 'direct';
      if (binding && binding.slotId) slot.value = binding.slotId;
      slot.disabled = mode.value !== 'slot';
      accountStatus.textContent = !account ? 'No account selected.' :
        account.error || (binding && !['direct','slot'].includes(binding.mode) ? 'Existing legacy binding: unchanged until explicitly saved.' : 'Saved revision: ' + account.egressRevision);
    };
    uid.addEventListener('change', chooseAccount);
    mode.addEventListener('change', () => { slot.disabled = mode.value !== 'slot'; });
    const getLoginRoute = () => mode.value === 'slot' ? {mode: 'slot', slotId: slot.value} : {mode: mode.value};
    const call = async (path, method, body) => {
      // Do not display server exceptions, response body snippets, or user secrets.
      try {
        const result = await request(path, {method, body});
        if (!result || result.error) throw new Error('request');
        if (method !== 'GET') notify('Saved / completed.', true);
        return result;
      } catch (_) { notify('Request failed. Refresh and check revisions, policy and required confirmations.'); return null; }
    };
    button('Bind account', routes, async () => {
      const account = accounts.find(a => a.uid === uid.value);
      if (!account || (mode.value === 'slot' && !slot.value)) { notify('Select an account and a valid slot.'); return; }
      const result = await call(BASE + '/bind', 'POST', {uid: account.uid, accountRevision: account.egressRevision, egress: getLoginRoute()});
      if (result) await refresh();
    });
    function edit(s) {
      const editRevision = revision;
      editor.replaceChildren();
      const form = node('form', undefined, editor);
      const name = input('Name', form); name.required = true;
      const scheme = select('Protocol', ['http','socks5','socks5h'].map(x => [x,x]), form);
      const host = input('Host (no credentials)', form); host.required = true; host.maxLength = 253;
      const port = input('Port', form, 'number'); port.min = '1'; port.max = '65535'; port.required = true;

      const username = input('Username', form); username.maxLength = 4096;
      const password = input('Password', form, 'password'); password.maxLength = 4096; password.autocomplete = 'new-password';
      const parseHost = () => {
        const value = host.value.trim();
        if (!value || (!value.includes(':') && !value.includes('@'))) return true;
        try {
          let parsedHost, parsedPort, user, pass;
          if (value.includes('@') || value.includes('://')) {
            const u = new URL(value.includes('://') ? value : scheme.value + '://' + value);
            if (!['http:', 'socks5:', 'socks5h:'].includes(u.protocol) || (u.pathname && u.pathname !== '/') || u.search || u.hash) throw Error();
            parsedHost = u.hostname; parsedPort = u.port;
            scheme.value = u.protocol.slice(0, -1);
            if (u.username || u.password) { user = decodeURIComponent(u.username); pass = decodeURIComponent(u.password); }
          } else {
            const parts = value.split(':');
            if (parts.length === 2) [parsedHost, parsedPort] = parts;
            else if (parts.length >= 4 && /^\d+$/.test(parts[1])) {
              parsedHost = parts[0]; parsedPort = parts[1]; user = parts[2]; pass = parts.slice(3).join(':');
            } else if (parts.length === 4 && /^\d+$/.test(parts[3])) {
              [user, pass, parsedHost, parsedPort] = parts;
            } else throw Error();
          }
          if (!parsedHost || !/^\d+$/.test(parsedPort) || +parsedPort < 1 || +parsedPort > 65535) throw Error();
          host.value = parsedHost; port.value = parsedPort;
          if (user !== undefined) { username.value = user; password.value = pass; }
          return true;
        } catch (_) { notify('Invalid proxy format. Use host:port or username:password@host:port.'); return false; }
      };
      host.addEventListener('change', parseHost);
      const clear = s ? input('Remove saved username / password', form, 'checkbox') : null;
      if (s) { name.value = s.name; scheme.value = s.endpoint.scheme; host.value = s.endpoint.host; port.value = s.endpoint.port; }
      if (clear) clear.addEventListener('change', () => { username.value = ''; password.value = ''; username.disabled = password.disabled = clear.checked; });
      const actions = node('div', undefined, form); actions.className = 'ps-editor-actions';
      const save = node('button', 'Save', actions); save.type = 'submit';
      const check = button('Check proxy', actions, async () => {
        if (!parseHost() || !host.reportValidity() || !port.reportValidity()) return;
        const body = {endpoint: {scheme: scheme.value, host: host.value, port: Number(port.value)}};
        if (username.value || password.value) body.auth = {username: username.value, password: password.value};
        else if (clear && clear.checked) body.auth = null;
        else if (s) body.slotId = s.id;
        check.disabled = true;
        try {
          const result = await call(BASE + '/test', 'POST', body);
          if (result) showProbe(result);
        } finally { setTimeout(() => { check.disabled = false; }, 5000); }
      });
      check.className = 'ps-check-draft';
      button('Cancel', actions, () => { username.value = ''; password.value = ''; editor.replaceChildren(); });
      form.addEventListener('submit', async event => {
        event.preventDefault();
        if (!parseHost()) return;
        const authAction = clear && clear.checked ? 'clear' : (username.value || password.value ? 'replace' : (s ? 'preserve' : 'clear'));
        const endpoint = {scheme: scheme.value, host: host.value, port: Number(port.value)};
        const endpointChanged = s && (endpoint.scheme !== s.endpoint.scheme || endpoint.host !== s.endpoint.host || endpoint.port !== s.endpoint.port);
        if (endpointChanged && !window.confirm('Change proxy endpoint for all accounts using this slot?')) return;
        let body = {revision: editRevision, name: name.value, endpoint, authAction};
        if (s) { body.confirmClear = !!(clear && clear.checked); body.confirmEndpointChange = !!endpointChanged; }
        if (authAction === 'replace') body.auth = {username: username.value, password: password.value};
        // Clear input nodes before the first await, including rejected requests.
        username.value = ''; password.value = ''; save.disabled = true;
        const pending = call(s ? BASE + '/' + s.id : BASE, s ? 'PATCH' : 'POST', body);
        body = null;
        const result = await pending;
        save.disabled = false;
        if (result) { editor.replaceChildren(); await refresh(); }
      });
    }
    async function refresh() {
      const data = await call(BASE, 'GET');
      if (!data || !Array.isArray(data.slots)) return;
      revision = data.revision;
      const previous = slot.value;
      heading.textContent = 'Proxy slots (' + data.slots.length + ')';
      list.replaceChildren(); slot.replaceChildren();
      data.slots.forEach(s => {
        const option = node('option', s.name + (s.enabled ? '' : ' (disabled)'), slot); option.value = s.id;
        const row = node('div', undefined, list);
        row.className = 'ps-row';
        node('strong', s.name, row);
        node('span', s.endpoint.scheme.toUpperCase() + ' · ' + s.endpoint.host + ':' + s.endpoint.port, row);
        node('span', s.enabled ? 'Enabled' : 'Disabled', row);
        button('Edit', row, () => edit(s));
        button(s.enabled ? 'Disable' : 'Enable', row, async () => {
          if (s.enabled && !window.confirm('Disable for all bindings? Already admitted connections may continue.')) return;
          if (await call(BASE + '/' + s.id, 'PATCH', {revision, enabled: !s.enabled})) await refresh();
        });
        button('Delete', row, async () => {
          if (!window.confirm('Delete this unreferenced slot permanently?')) return;
          if (await call(BASE + '/' + s.id, 'DELETE', {revision})) await refresh();
        });
        button('Check proxy', row, async () => {
          const result = await call(BASE + '/' + s.id + '/test', 'POST', {revision});
          if (result) showProbe(result);
        });
      });
      if (Array.from(slot.options).some(o => o.value === previous)) slot.value = previous;
      const previousUid = uid.value;
      accounts = Array.isArray(data.accounts) ? data.accounts : [];
      uid.replaceChildren();
      accounts.forEach(a => { const option = node('option', a.nickname ? a.nickname + ' (' + a.uid + ')' : a.uid, uid); option.value = a.uid; });
      if (accounts.some(a => a.uid === previousUid)) uid.value = previousUid;
      chooseAccount();
    }
    const toolbar = node('div', undefined, container); toolbar.className = 'ps-toolbar';
    toolbar.appendChild(heading);
    button('New slot', toolbar, () => edit(null));
    button('Refresh', toolbar, refresh);
    container.appendChild(routes); container.appendChild(toolbar);
    container.appendChild(list); container.appendChild(editor); container.appendChild(status); container.appendChild(notes);
    refresh();
    return {getLoginRoute, refresh, destroy() { container.replaceChildren(); }};
  }
  window.QoderProxySlots = Object.freeze({mount});
}());
