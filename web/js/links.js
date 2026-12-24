'use strict';
(() => {
  const { byId, t, store } = App;
  function render() {
    const query = byId('search').value.trim().toLowerCase();
    const all = store.all();
    const shown = all.filter((item) => (item.slug + ' ' + (item.title || '') + ' ' + (item.url || '')).toLowerCase().includes(query));
    byId('list').replaceChildren(...shown.map((item) => App.linkRow(item, (entry) => {
      if (!confirm(t('Remove {0} from this list? The link keeps working, but you lose the key that lets you edit it.', entry.slug))) return;
      store.remove(entry.slug);
      render();
    })));
    byId('empty').hidden = all.length > 0;
    byId('export').disabled = all.length === 0;
  }
  byId('search').addEventListener('input', render);
  byId('export').addEventListener('click', () => {
    App.download('my-links.json', JSON.stringify(store.all(), null, 2), 'application/json');
    App.toast(t('Keep this file private. It lets anyone edit your links.'));
  });
  byId('import').addEventListener('click', () => byId('importFile').click());
  byId('importFile').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    let added = 0;
    try {
      const known = new Set(store.all().map((item) => item.slug));
      const items = JSON.parse(await file.text()).filter((item) => item && typeof item.slug === 'string' && /^[A-Za-z0-9-]{1,31}$/.test(item.slug) && !known.has(item.slug))
        .map((item) => ({ slug: item.slug, url: String(item.url || ''), title: String(item.title || ''), token: String(item.token || ''), created: String(item.created || '') }));
      added = items.length;
      store.save([...store.all(), ...items]);
    } catch (e) { App.toast(t('This file is not an exported list.')); return; }
    App.toast(App.count(added, 'link added', 'links added'));
    render();
  });
  render();
})();
