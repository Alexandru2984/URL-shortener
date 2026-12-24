'use strict';
(() => {
  const { byId, el } = App;
  App.api('/openapi.json').then((reply) => {
    if (!reply.ok) { byId('endpoints').replaceChildren(el('p', {}, reply.message)); return; }
    const rows = [];
    for (const [path, methods] of Object.entries(reply.data.paths)) {
      for (const [method, info] of Object.entries(methods)) {
        const security = (info.security || []).map((item) => Object.keys(item)[0]);
        const access = security.includes('CreatorToken') ? 'Token' : security.includes('ManageToken') ? 'Owner' : security.length ? 'Admin' : 'Open';
        rows.push(el('tr', {}, el('td', {}, el('code', {}, method.toUpperCase() + ' ' + path)), el('td', {}, info.summary), el('td', {}, access)));
      }
    }
    byId('endpoints').replaceChildren(el('div', { class: 'table' }, el('table', {}, el('thead', {}, el('tr', {}, ...['Endpoint', 'What it does', 'Access'].map((head) => el('th', { scope: 'col' }, head)))), el('tbody', {}, ...rows))));
  });
  byId('console').addEventListener('submit', async (event) => {
    event.preventDefault();
    const output = byId('output'), method = byId('method').value, path = byId('path').value.trim();
    output.hidden = false;
    // Only paths on this site: credentials typed here must not leave it.
    if (!/^\/(?!\/)/.test(path)) { output.textContent = 'The path must start with a single /'; return; }
    const headers = {};
    if (byId('header').value && byId('secret').value) headers[byId('header').value] = byId('secret').value;
    const hasBody = method === 'POST' || method === 'PATCH';
    if (hasBody) headers['Content-Type'] = 'application/json';
    output.textContent = 'Sending…';
    try {
      const response = await fetch(path, { method, headers, body: hasBody ? byId('body').value || '{}' : undefined, redirect: 'manual', cache: 'no-store' });
      const text = response.type === 'opaqueredirect' ? 'A redirect. Browsers do not show its target here.' : await response.text();
      let shown = text;
      try { shown = JSON.stringify(JSON.parse(text), null, 2); } catch (e) { /* plain text */ }
      output.textContent = (response.status ? response.status + ' ' + response.statusText + '\n\n' : '') + shown.slice(0, 20000);
    } catch (e) { output.textContent = 'The request failed. Check the path and your connection.'; }
  });
})();
