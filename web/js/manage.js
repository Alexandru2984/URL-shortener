'use strict';
(() => {
  const { byId, t, showError, store } = App;
  const slug = byId('manage').dataset.slug, form = byId('form'), box = byId('error');
  const hash = location.hash.slice(1);
  const token = /^[A-Za-z0-9]{32}$/.test(hash) ? hash : store.token(slug);
  if (hash) history.replaceState(null, '', location.pathname);
  let current = null;

  function fail(message) {
    byId('summary').textContent = t('These settings are private.');
    showError(box, message);
  }
  function fill(link) {
    current = link;
    byId('url').value = link.url;
    byId('title').value = link.title || '';
    byId('clicks').value = link.max_clicks || '';
    byId('ttl').value = '-1';
    byId('ttlKeep').textContent = link.expires_at ? App.formatTime(link.expires_at) : t('Never');
    byId('ttlNever').hidden = !link.expires_at;
    byId('password').value = '';
    byId('password').placeholder = link.has_password ? t('Set. Type a new one to change it') : t('None');
    byId('clearRow').hidden = !link.has_password;
    byId('clearPassword').checked = false;
    byId('active').checked = link.is_active;
    byId('interstitial').checked = link.interstitial;
    byId('private').checked = link.stats_private;
    byId('summary').textContent = t('{0} since {1}.', App.count(link.total_visits, 'visit', 'visits'), App.formatTime(link.created_at));
    form.hidden = false;
    const saved = store.all().find((item) => item.slug === slug);
    store.save(saved ? store.all().map((item) => (item.slug === slug ? { ...item, url: link.url, title: link.title || '', token } : item))
      : [{ slug, url: link.url, title: link.title || '', token, created: new Date().toISOString() }, ...store.all()]);
  }

  if (!token) { fail(t('This browser does not have the key for this link. Open the settings link you got when you created it.')); return; }
  App.api('/api/manage/' + slug, { manage: token }).then((reply) => (reply.ok ? fill(reply.data) : fail(reply.message)));

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showError(box, '');
    const changes = {
      url: byId('url').value.trim(), title: byId('title').value.trim(), max_clicks: Number(byId('clicks').value || 0),
      ttl_hours: Number(byId('ttl').value), interstitial: byId('interstitial').checked, stats_private: byId('private').checked
    };
    if (byId('active').checked !== current.is_active) changes.is_active = byId('active').checked;
    if (byId('clearPassword').checked) changes.password = '';
    else if (byId('password').value) changes.password = byId('password').value;
    const reply = await App.busy(event.submitter || form.querySelector('[type=submit]'), () => App.api('/api/manage/' + slug, { method: 'PATCH', manage: token, body: changes }));
    if (!reply.ok) { showError(box, reply.message); box.scrollIntoView({ block: 'center' }); return; }
    fill(reply.data);
    App.toast(t('Saved'));
  });
  byId('remove').addEventListener('click', async () => {
    if (!confirm(t('Delete this link and its statistics? This cannot be undone.'))) return;
    const reply = await App.api('/api/manage/' + slug, { method: 'DELETE', manage: token });
    if (!reply.ok) { showError(box, reply.message); return; }
    store.remove(slug);
    location.href = t('/links');
  });
})();
