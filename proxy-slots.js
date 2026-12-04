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
    node('h3', 'Proxy slots', container);
    node('p', 'Shared slots do not guarantee a unique or stable IP. Disable blocks new admissions; open streams may drain. HTTP proxy authentication is unencrypted on the proxy leg.', container);
    const status = node('p', '', container);
    const list = node('div', undefined, container);
    const editor = node('div', undefined, container);
    const routes = node('div', undefined, container);
    const mode = select('Account / login route', [['direct','No proxy (Direct)'],['slot','Proxy slot']], routes);
    const slot = select('Slot', [], routes);
    const uid = input('Account UID', routes);
    const accountRevision = input('Account revision', routes, 'number'); accountRevision.min = '0';
    const getLoginRoute = () => mode.value === 'slot' ? {mode: 'slot', slotId: slot.value} : {mode: mode.value};
    const call = async (path, method, body) => {
      // Do not display server exceptions, response body snippets, or user secrets.
      try {
        const result = await request(path, {method, body});
        if (!result || result.error) throw new Error('request');
        status.textContent = 'Saved / completed.';
        return result;
      } catch (_) { status.textContent = 'Request failed. Refresh and check revisions, policy and required confirmations.'; return null; }
    };
    button('Bind account', routes, async () => {
      await call(BASE + '/bind', 'POST', {uid: uid.value, accountRevision: Number(accountRevision.value), egress: getLoginRoute()});
      await refresh();
    });
    function edit(s) {
      const editRevision = revision;
      editor.replaceChildren();
      const form = node('form', undefined, editor);
      const name = input('Name', form); name.required = true;
      const scheme = select('Protocol', ['http','socks5','socks5h'].map(x => [x,x]), form);
      const host = input('Host (no credentials)', form); host.required = true; host.maxLength = 253;
      const port = input('Port', form, 'number'); port.min = '1'; port.max = '65535'; port.required = true;
      const action = select('Credentials', (s ? ['preserve','replace','clear'] : ['clear','replace']).map(x => [x,x]), form);
      const username = input('Username', form); username.maxLength = 4096;
      const password = input('Password', form, 'password'); password.maxLength = 4096; password.autocomplete = 'new-password';
      const clear = input('Confirm credential clearing', form, 'checkbox');
      const changed = input('Confirm endpoint change', form, 'checkbox');
      if (s) { name.value = s.name; scheme.value = s.endpoint.scheme; host.value = s.endpoint.host; port.value = s.endpoint.port; }
      const toggle = () => { username.value = ''; password.value = ''; username.disabled = password.disabled = action.value !== 'replace'; };
      toggle(); action.addEventListener('change', toggle);
      const save = node('button', 'Save', form); save.type = 'submit';
      button('Cancel', form, () => { username.value = ''; password.value = ''; editor.replaceChildren(); });
      form.addEventListener('submit', async event => {
        event.preventDefault();
        let body = {revision: editRevision, name: name.value, endpoint: {scheme: scheme.value, host: host.value, port: Number(port.value)}, authAction: action.value};
        if (s) { body.confirmClear = clear.checked; body.confirmEndpointChange = changed.checked; }
        if (action.value === 'replace') body.auth = {username: username.value, password: password.value};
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
      list.replaceChildren(); slot.replaceChildren();
      data.slots.forEach(s => {
        const option = node('option', s.name + (s.enabled ? '' : ' (disabled)'), slot); option.value = s.id;
        const row = node('div', undefined, list);
        node('span', s.name + ' — ' + s.endpoint.scheme + '://' + s.endpoint.host + ':' + s.endpoint.port + ' — bindings: ' + (s.bindingCount === null ? 'unknown' : s.bindingCount) + (s.enabled ? ' — enabled ' : ' — disabled '), row);
        button('Edit', row, () => edit(s));
        button(s.enabled ? 'Disable' : 'Enable', row, async () => {
          if (s.enabled && !window.confirm('Disable for all bindings? Already admitted connections may continue.')) return;
          await call(BASE + '/' + s.id, 'PATCH', {revision, enabled: !s.enabled}); await refresh();
        });
        button('Delete', row, async () => {
          if (!window.confirm('Delete this unreferenced slot permanently?')) return;
          await call(BASE + '/' + s.id, 'DELETE', {revision}); await refresh();
        });
        button('Test', row, async () => {
          const result = await call(BASE + '/' + s.id + '/test', 'POST', {revision});
          if (result) status.textContent = result.ok ? 'Fixed target reachable; not an account or exit-IP verification.' : 'Probe failed.';
        });
      });
      if (Array.from(slot.options).some(o => o.value === previous)) slot.value = previous;
    }
    button('New slot', container, () => edit(null));
    button('Refresh', container, refresh);
    refresh();
    return {getLoginRoute, refresh, destroy() { container.replaceChildren(); }};
  }
  window.QoderProxySlots = Object.freeze({mount});
}());
