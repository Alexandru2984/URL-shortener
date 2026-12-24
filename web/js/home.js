'use strict';
(() => {
  const { byId, el, t, api, showError, store } = App;
  const isPublic = document.body.dataset.public === '1';
  const form = byId('one'), url = byId('url'), errorBox = byId('error'), result = byId('result');
  const host = document.body.dataset.host;

  // People often type an address without the scheme.
  function normalize(value) {
    const text = value.trim();
    return text && !/^[a-z][a-z0-9+.-]*:/i.test(text) && /^[^\s/]+\.[^\s/]+/.test(text) ? 'https://' + text : text;
  }

  byId('tokenRow').hidden = isPublic;
  byId('terms').hidden = !isPublic;
  if (isPublic) {
    byId('ttlDefault').textContent = t('After 1 year');
    form.addEventListener('focusin', App.prepare, { once: true });
    // A token is still useful here: it unlocks routing and tags.
    byId('routing').addEventListener('toggle', () => {
      byId('tokenRow').hidden = !byId('routing').open;
      byId('tokenRow').querySelector('.help').textContent = t('Routing and tags need an access token.');
    });
  }

  App.pressGroup(document.querySelector('.hero .switch'), 'mode', (mode) => {
    form.hidden = mode !== 'one';
    byId('many').hidden = mode !== 'many';
    result.hidden = mode !== 'one';
  });

  // ---- custom ending ----
  let slugTimer = 0;
  byId('slug').addEventListener('input', () => {
    const value = byId('slug').value.trim(), help = byId('slugHelp');
    clearTimeout(slugTimer);
    help.className = 'help';
    byId('words').disabled = Boolean(value);
    if (!value) { help.textContent = t('Leave empty for a random one.'); return; }
    slugTimer = setTimeout(async () => {
      const reply = await api('/api/slug?value=' + encodeURIComponent(value));
      if (!reply.ok || byId('slug').value.trim() !== value) return;
      const slug = reply.data.slug;
      help.textContent = !slug ? t('Use letters, digits and dashes.') : reply.data.available ? t('{0} is free.', host + '/' + slug) : t('{0} is taken.', host + '/' + slug);
      help.classList.add(reply.data.available ? 'good' : 'bad');
    }, 350);
  });

  function collect() {
    const payload = { url: normalize(url.value) };
    for (const field of form.querySelectorAll('[name]')) {
      if (field === url || !field.value) continue;
      const value = field.value.trim();
      const numeric = field.type === 'number' || field.name === 'ttl_hours' || field.name === 'redirect_code';
      if (value && value !== '0' || (numeric && field.name.startsWith('time_'))) payload[field.name] = numeric ? Number(value) : value;
    }
    if (payload.redirect_code === 302) delete payload.redirect_code;
    if (byId('interstitial').checked) payload.interstitial = true;
    if (byId('private').checked) payload.stats_private = true;
    if (byId('words').checked && !payload.custom_slug) payload.slug_style = 'words';
    return payload;
  }

  function showResult(data, payload) {
    const label = host + '/' + data.slug;
    const share = navigator.share ? el('button', { class: 'button quiet', type: 'button', onclick: () => navigator.share({ title: payload.title || label, url: data.short_url }).catch(() => {}) }, t('Share')) : null;
    const ticket = el('article', { class: 'ticket ticket-result' },
      el('div', { class: 'ticket-main' },
        el('p', { class: 'kicker' }, t('Your short link')),
        el('a', { class: 'result-link', href: data.short_url, target: '_blank', rel: 'noopener' }, host + '/', el('wbr'), el('strong', {}, data.slug)),
        el('p', { class: 'address' }, payload.url),
        el('div', { class: 'button-row' },
          el('button', { class: 'button', type: 'button', onclick: () => App.copy(data.short_url, t('Link copied')) }, t('Copy')), share),
        el('p', { class: 'ticket-links' },
          el('a', { href: t('/manage/') + data.slug }, t('Edit')),
          el('a', { href: t('/stats/') + data.slug }, t('Statistics')),
          el('a', { href: '/p/' + data.slug }, t('Preview')))),
      el('div', { class: 'ticket-stub' },
        el('img', { src: '/qr/' + data.slug + '.svg', alt: t('QR code for {0}', label), width: '180', height: '180' }),
        el('a', { href: '/qr/' + data.slug + '.png?download=1&size=1024' }, t('Download QR'))));
    result.replaceChildren(ticket);
    ticket.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }

  function remember(data, payload) {
    store.add({ slug: data.slug, url: payload.url, title: payload.title || '', token: data.manage_token || store.token(data.slug), created: new Date().toISOString() });
    renderRecent();
  }

  function renderRecent() {
    const items = store.all();
    byId('recent').hidden = items.length === 0;
    byId('recentList').replaceChildren(...items.slice(0, 5).map((item) => App.linkRow(item)));
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showError(errorBox, '');
    const payload = collect();
    if (!payload.url) { showError(errorBox, t('Paste a link first.')); url.focus(); return; }
    const token = byId('token').value.trim();
    if (!isPublic && !token) { showError(errorBox, t('Enter your access token to create a link.')); byId('token').focus(); return; }
    const reply = await App.busy(byId('submit'), () => App.create('/shorten', payload, token));
    if (!reply.ok) { showError(errorBox, reply.status === 401 ? t('This access token is not valid.') : reply.message); return; }
    showResult(reply.data, payload);
    remember(reply.data, payload);
    url.value = '';
    byId('slug').value = '';
    byId('slug').dispatchEvent(new Event('input'));
  });

  byId('many').addEventListener('submit', async (event) => {
    event.preventDefault();
    const box = byId('manyError'), token = byId('manyToken').value.trim();
    const urls = byId('urls').value.split('\n').map(normalize).filter(Boolean);
    showError(box, '');
    if (!urls.length || urls.length > 25) { showError(box, urls.length ? t('That is {0}. The limit is 25.', App.count(urls.length, 'link', 'links')) : t('Paste at least one link.')); return; }
    if (!token) { showError(box, t('Creating many links at once needs an access token.')); byId('manyToken').focus(); return; }
    const tags = byId('manyTags').value.trim();
    const links = urls.map((link) => (tags ? { url: link, tags } : { url: link }));
    const reply = await App.busy(event.submitter || byId('many').querySelector('[type=submit]'), () => api('/api/bulk/shorten', { body: { links }, token }));
    if (!reply.data || !Array.isArray(reply.data.results)) { showError(box, reply.message); return; }
    byId('manyResult').replaceChildren(...reply.data.results.map((item) => {
      if (item.error) return el('li', { class: 'row' }, el('div', { class: 'row-main' }, el('span', { class: 'row-title bad' }, t(item.error)), el('span', { class: 'row-sub' }, item.url)));
      const entry = { slug: item.slug, url: item.url, title: '', token: item.manage_token, created: new Date().toISOString() };
      store.add(entry);
      return App.linkRow(entry);
    }));
    const made = reply.data.results.filter((item) => item.short_url).map((item) => item.short_url);
    if (made.length) byId('manyResult').append(el('li', { class: 'row' }, el('button', { class: 'button quiet', type: 'button', onclick: () => App.copy(made.join('\n'), App.count(made.length, 'link copied', 'links copied')) }, t('Copy all'))));
    renderRecent();
  });

  byId('check').addEventListener('submit', (event) => {
    event.preventDefault();
    const link = byId('checkInput').value.trim();
    // A bare ending, such as "spring-sale", belongs to this site.
    if (/^[A-Za-z0-9-]{1,31}\+?$/.test(link)) location.href = t('/inspect/') + link.replace('+', '');
    else location.href = t('/link-checker') + '#' + encodeURIComponent(link);
  });

  // Text shared from another app, or a paste anywhere on the page, goes to the main field.
  const shared = new URLSearchParams(location.search || location.hash.slice(1));
  const incoming = [shared.get('url'), shared.get('text'), shared.get('title')].filter(Boolean).join(' ').match(/https?:\/\/\S+/);
  if (incoming) { url.value = incoming[0]; history.replaceState(null, '', t('/')); }
  document.addEventListener('paste', (event) => {
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || form.hidden) return;
    const text = normalize((event.clipboardData || { getData: () => '' }).getData('text'));
    if (/^https?:\/\//i.test(text)) { url.value = text; url.focus(); }
  });
  renderRecent();
})();
