'use strict';
(() => {
  const { byId, el, showError, formatTime } = App;
  let key = '', links = [], editing = null;
  const errorBox = byId('panelError');
  const call = async (path, options) => {
    const reply = await App.api(path, { ...options, token: key });
    if (reply.status === 401) lock('The key was not accepted.');
    return reply;
  };
  function lock(message) {
    key = '';
    byId('key').value = '';
    byId('panel').hidden = true;
    byId('login').hidden = false;
    showError(byId('loginError'), message);
  }
  const button = (label, action, danger) => el('button', { type: 'button', class: 'link-button' + (danger ? ' bad' : ''), onclick: action }, label);
  const cell = (...children) => el('td', {}, ...children);
  function fill(id, rows, columns, empty) {
    byId(id).replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: String(columns), class: 'help' }, empty))]));
  }

  // ---- links ----
  function state(link) {
    const notes = [link.is_active ? (link.is_expired ? 'Expired' : 'Active') : 'Disabled'];
    if (link.has_password) notes.push('password');
    if (link.max_clicks) notes.push('limit ' + link.max_clicks);
    if (link.mobile_url || link.alt_url || link.geo_url) notes.push('routing');
    if (link.created_by && link.created_by !== 'admin') notes.push('by ' + link.created_by);
    if (link.tags) notes.push(link.tags.split(',').map((tag) => '#' + tag).join(' '));
    return el('td', {}, notes.join(', '), link.open_reports ? el('strong', { class: 'bad' }, ' ' + link.open_reports + (link.open_reports === 1 ? ' report' : ' reports')) : null);
  }
  async function loadLinks() {
    const query = new URLSearchParams();
    for (const id of ['q', 'tag', 'status']) if (byId(id).value.trim()) query.set(id, byId(id).value.trim());
    const reply = await call('/api/admin/links?' + query);
    if (!reply.ok) { showError(errorBox, reply.message); return false; }
    links = reply.data;
    const sum = (field) => links.reduce((total, link) => total + link[field], 0).toLocaleString();
    byId('totals').replaceChildren(...[['Links', links.length.toLocaleString()], ['Active', links.filter((link) => link.is_active && !link.is_expired).length.toLocaleString()], ['Visits', sum('total_visits')], ['Open reports', sum('open_reports')]]
      .map(([name, value]) => el('div', {}, el('dt', {}, name), el('dd', {}, value))));
    fill('linkRows', links.map((link) => el('tr', {},
      cell(el('input', { type: 'checkbox', value: link.slug, 'aria-label': 'Select ' + link.slug })),
      cell(el('a', { href: '/inspect/' + link.slug, target: '_blank', rel: 'noopener' }, link.slug), link.title ? el('span', { class: 'row-sub' }, link.title) : null),
      el('td', { class: 'wrap' }, link.url), state(link), cell(link.total_visits + ' / ' + link.unique_visitors),
      el('td', { class: 'actions' }, button('Edit', () => openEdit(link)), el('a', { href: '/stats/' + link.slug, target: '_blank', rel: 'noopener' }, 'Stats'), button('Delete', () => remove([link.slug]), true)))), 6, 'No links match.');
    return true;
  }
  async function remove(slugs) {
    if (!confirm('Delete ' + (slugs.length === 1 ? slugs[0] : slugs.length + ' links') + ' and the statistics?')) return;
    await bulk('delete', slugs);
  }
  async function bulk(action, slugs) {
    for (let i = 0; i < slugs.length; i += 50) {
      const reply = await call('/api/admin/bulk-action', { body: { action, slugs: slugs.slice(i, i + 50) } });
      if (!reply.ok) { showError(errorBox, reply.message); break; }
    }
    await loadLinks();
  }
  document.querySelectorAll('[data-bulk]').forEach((node) => node.addEventListener('click', () => {
    const slugs = [...byId('linkRows').querySelectorAll('input:checked')].map((box) => box.value);
    if (!slugs.length) { App.toast('Select some links first'); return; }
    if (node.dataset.bulk === 'delete') remove(slugs);
    else bulk(node.dataset.bulk, slugs);
  }));
  byId('filters').addEventListener('submit', (event) => { event.preventDefault(); loadLinks(); });

  function openEdit(link) {
    editing = link;
    byId('editTitle').textContent = 'Edit ' + link.slug;
    byId('eUrl').value = link.url;
    byId('eMobile').value = link.mobile_url || '';
    byId('eTitle').value = link.title || '';
    byId('eTags').value = link.tags || '';
    byId('eClicks').value = link.max_clicks;
    byId('eTtl').value = '';
    byId('ePassword').value = '';
    byId('eClear').checked = false;
    byId('eActive').value = link.is_active ? '1' : '0';
    showError(byId('editError'), '');
    byId('edit').showModal();
  }
  byId('editCancel').addEventListener('click', () => byId('edit').close());
  byId('editForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const changes = {
      url: byId('eUrl').value.trim(), mobile_url: byId('eMobile').value.trim(), title: byId('eTitle').value.trim(), tags: byId('eTags').value.trim(),
      max_clicks: Number(byId('eClicks').value || 0), ttl_hours: byId('eTtl').value === '' ? -1 : Number(byId('eTtl').value), is_active: byId('eActive').value === '1'
    };
    if (byId('eClear').checked) changes.password = '';
    else if (byId('ePassword').value) changes.password = byId('ePassword').value;
    const reply = await call('/api/admin/links/' + editing.slug, { method: 'PUT', body: changes });
    if (!reply.ok) { showError(byId('editError'), reply.message); return; }
    byId('edit').close();
    App.toast('Saved');
    loadLinks();
  });

  async function save(path, name) {
    const reply = await call(path, { raw: true });
    if (reply.ok) App.download(name, await reply.data.blob());
    else showError(errorBox, reply.message);
  }
  byId('exportCsv').addEventListener('click', () => save('/api/admin/export.csv', 'links.csv'));
  byId('backup').addEventListener('click', () => save('/api/admin/backup.json', 'links-snapshot.json'));
  byId('restore').addEventListener('click', () => byId('restoreFile').click());
  byId('restoreFile').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    let snapshot;
    try { snapshot = JSON.parse(await file.text()); } catch (e) { showError(errorBox, 'This file is not a snapshot.'); return; }
    const reply = await call('/api/admin/restore', { body: Array.isArray(snapshot) ? { links: snapshot } : snapshot });
    if (!reply.ok) { showError(errorBox, reply.message); return; }
    App.toast(reply.data.restored + ' restored, ' + reply.data.skipped + ' skipped');
    loadLinks();
  });
  byId('cleanup').addEventListener('click', async () => {
    if (!confirm('Delete every expired link and its statistics?')) return;
    const reply = await call('/api/admin/cleanup', { body: {} });
    if (reply.ok) App.toast(reply.data.expired_removed + ' deleted');
    loadLinks();
  });

  // ---- other sections ----
  const loaders = {
    links: loadLinks,
    async reports() {
      const reply = await call('/api/admin/reports');
      if (!reply.ok) { showError(errorBox, reply.message); return; }
      const settle = (report, action) => async () => {
        const done = await call('/api/admin/reports/' + report.id, { body: { action } });
        if (!done.ok) showError(errorBox, done.message);
        loaders.reports();
      };
      fill('reportRows', reply.data.map((report) => el('tr', {},
        el('td', { class: 'wrap' }, el('a', { href: '/inspect/' + report.slug, target: '_blank', rel: 'noopener' }, report.slug), el('span', { class: 'row-sub' }, report.url || 'deleted')),
        el('td', { class: 'wrap' }, report.reason, report.details ? el('span', { class: 'row-sub' }, report.details) : null), cell(formatTime(report.created_at)), cell(report.status),
        el('td', { class: 'actions' }, ...(report.status === 'open' ? [button('Disable link', settle(report, 'disable'), true), button('Dismiss', settle(report, 'dismiss'))] : [])))), 5, 'No reports.');
    },
    async tokens() {
      const reply = await call('/api/admin/tokens');
      if (!reply.ok) { showError(errorBox, reply.message); return; }
      fill('tokenRows', reply.data.map((token) => el('tr', {}, cell(token.name), cell(token.token_prefix + '…'), cell(formatTime(token.expires_at) || 'Never'), cell(String(token.usage_count) + (token.last_used_at ? ', last ' + formatTime(token.last_used_at) : '')),
        el('td', { class: 'actions' }, button('Revoke', async () => {
          if (!confirm('Revoke ' + token.name + '? Apps that use it stop working.')) return;
          await call('/api/admin/tokens/' + token.id, { method: 'DELETE' });
          loaders.tokens();
        }, true)))), 5, 'No tokens yet.');
    },
    async domains() {
      const reply = await call('/api/admin/blacklist');
      if (!reply.ok) { showError(errorBox, reply.message); return; }
      fill('domainRows', (reply.data.blacklist || []).map((item) => el('tr', {}, cell(item.pattern), el('td', { class: 'wrap' }, item.reason || ''), cell(formatTime(item.created_at)),
        el('td', { class: 'actions' }, button('Unblock', async () => {
          await call('/api/admin/blacklist/' + encodeURIComponent(item.pattern), { method: 'DELETE' });
          loaders.domains();
        })))), 4, 'No blocked domains.');
    },
    async audit() {
      const reply = await call('/api/admin/audit');
      if (!reply.ok) { showError(errorBox, reply.message); return; }
      fill('auditRows', reply.data.map((item) => el('tr', {}, cell(formatTime(item.created_at)), cell(item.event_type), cell(item.actor), el('td', { class: 'wrap' }, item.target || ''), el('td', { class: 'wrap' }, item.details || ''))), 5, 'Nothing recorded yet.');
    },
    async system() {
      const [info, metrics] = await Promise.all([call('/api/admin/system'), call('/metrics', { raw: true })]);
      if (info.ok) byId('systemFacts').replaceChildren(...Object.entries(info.data).map(([name, value]) => el('div', {}, el('dt', {}, name.replace(/_/g, ' ')), el('dd', {}, String(value)))));
      if (metrics.ok) byId('metrics').textContent = await metrics.data.text();
    }
  };
  App.pressGroup(byId('panel').querySelector('.switch'), 'tab', (tab) => {
    showError(errorBox, '');
    document.querySelectorAll('[data-panel]').forEach((panel) => { panel.hidden = panel.dataset.panel !== tab; });
    loaders[tab]();
  });
  byId('tokenForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const reply = await call('/api/admin/tokens', { body: { name: byId('tokenName').value.trim(), ttl_days: Number(byId('tokenDays').value || 0) } });
    if (!reply.ok) { showError(errorBox, reply.message); return; }
    byId('newToken').hidden = false;
    byId('newToken').replaceChildren(el('p', {}, 'Copy it now. It will not be shown again.'), el('pre', { class: 'secret' }, reply.data.token), el('button', { class: 'button quiet', type: 'button', onclick: () => App.copy(reply.data.token) }, 'Copy token'));
    byId('tokenName').value = '';
    loaders.tokens();
  });
  byId('domainForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const reply = await call('/api/admin/blacklist', { body: { pattern: byId('pattern').value.trim(), reason: byId('domainReason').value.trim() } });
    if (!reply.ok) { showError(errorBox, reply.message); return; }
    showError(errorBox, '');
    byId('domainForm').reset();
    loaders.domains();
  });
  byId('maintenance').addEventListener('click', async (event) => {
    const reply = await App.busy(event.currentTarget, () => call('/api/admin/maintenance', { body: {} }));
    App.toast(reply.ok ? 'Done' : reply.message);
    loaders.system();
  });
  byId('loginForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    key = byId('key').value.trim();
    showError(byId('loginError'), '');
    if (!key || !(await loadLinks())) { if (key) lock(errorBox.textContent || 'Could not sign in.'); return; }
    byId('key').value = '';
    byId('login').hidden = true;
    byId('panel').hidden = false;
  });
})();
