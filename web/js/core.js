'use strict';
// Shared helpers. Every other script uses them through the App object.
const App = (() => {
  const body = document.body;
  const byId = (id) => document.getElementById(id);

  // Romanian pages load ro.js first. English texts are the keys, as in the page templates.
  const catalog = typeof RO === 'object' ? RO : null;
  const locale = catalog ? 'ro' : undefined;
  function t(text, ...values) {
    const found = (catalog && catalog.text[text]) || text;
    return values.length ? found.replace(/\{(\d)\}/g, (match, index) => String(values[index])) : found;
  }
  // Romanian has three forms: 1 link, 2 linkuri, 20 de linkuri.
  function count(number, one, other) {
    const form = catalog ? catalog.forms[other][{ one: 0, few: 1 }[new Intl.PluralRules('ro').select(number)] ?? 2] : number === 1 ? one : other;
    return number.toLocaleString(locale) + ' ' + form;
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else if (key in node && typeof value !== 'string') node[key] = value;
      else node.setAttribute(key, value === true ? '' : value);
    }
    node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
    return node;
  }

  let toastTimer = 0;
  function toast(message) {
    const box = byId('toast');
    box.textContent = message;
    box.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => box.classList.remove('show'), 2600);
  }

  function showError(node, message) {
    node.textContent = message || '';
    node.hidden = !message;
  }

  async function copy(text, message) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      const area = el('textarea', { class: 'sr', readOnly: true });
      area.value = text;
      body.append(area);
      area.select();
      const done = document.execCommand('copy');
      area.remove();
      if (!done) { toast(t('Copy it by hand: {0}', text)); return; }
    }
    toast(message || t('Copied'));
  }

  // Never throws for HTTP errors: callers get { ok, status, data } with a readable message.
  async function api(path, options) {
    const opts = options || {};
    const headers = {};
    if (opts.token) headers['X-API-Key'] = opts.token;
    if (opts.manage) headers['X-Manage-Token'] = opts.manage;
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await fetch(path, {
        method: opts.method || (opts.body === undefined ? 'GET' : 'POST'),
        headers, cache: 'no-store',
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body)
      });
    } catch (e) {
      return { ok: false, status: 0, data: null, message: t('No connection. Check your internet and try again.') };
    }
    if (opts.raw && response.ok) return { ok: true, status: response.status, data: response };
    let data = null;
    try { data = await response.json(); } catch (e) { /* not JSON */ }
    const fallback = response.status === 429 ? t('Too many requests. Wait a minute and try again.') : t('Something went wrong. Try again.');
    return { ok: response.ok, status: response.status, data, message: response.ok ? '' : (data && data.error && t(data.error)) || fallback };
  }

  // ---- proof of work for anonymous requests ----
  function solve(challenge, bits) {
    return new Promise((resolve, reject) => {
      const worker = new Worker(body.dataset.worker);
      worker.onmessage = (event) => { worker.terminate(); resolve(event.data); };
      worker.onerror = () => { worker.terminate(); reject(new Error('worker')); };
      worker.postMessage({ challenge, bits });
    });
  }
  let prepared = null;
  // Solving starts as soon as a form is used, so submitting feels immediate.
  function prepare() {
    if (prepared || body.dataset.public !== '1') return;
    const started = Date.now();
    prepared = api('/api/challenge').then(async (reply) => {
      if (!reply.ok) return null;
      const solution = await solve(reply.data.challenge, reply.data.bits);
      return { pow: { challenge: reply.data.challenge, solution }, expires: started + 240000 };
    }).catch(() => null);
  }
  async function create(path, payload, token) {
    if (token || body.dataset.public !== '1') return api(path, { body: payload, token });
    prepare();
    let ready = await prepared;
    prepared = null;
    if (ready && ready.expires < Date.now()) ready = null;
    let reply = await api(path, { body: ready ? { ...payload, pow: ready.pow } : payload });
    if (reply.status === 428 && reply.data && reply.data.challenge) {
      const solution = await solve(reply.data.challenge, reply.data.bits);
      reply = await api(path, { body: { ...payload, pow: { challenge: reply.data.challenge, solution } } });
    }
    return reply;
  }

  // ---- links remembered in this browser ----
  const KEY = 'links';
  const store = {
    all() {
      try {
        const list = JSON.parse(localStorage.getItem(KEY) || '[]');
        return Array.isArray(list) ? list.filter((item) => item && /^[A-Za-z0-9-]{1,31}$/.test(item.slug)) : [];
      } catch (e) { return []; }
    },
    save(list) {
      try { localStorage.setItem(KEY, JSON.stringify(list.slice(0, 500))); return true; } catch (e) { return false; }
    },
    add(item) { return this.save([item, ...this.all().filter((old) => old.slug !== item.slug)]); },
    remove(slug) { return this.save(this.all().filter((item) => item.slug !== slug)); },
    token(slug) { const item = this.all().find((entry) => entry.slug === slug); return item ? item.token : ''; }
  };

  function download(name, data, type) {
    const url = URL.createObjectURL(data instanceof Blob ? data : new Blob([data], { type }));
    const link = el('a', { href: url, download: name });
    body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // Database times are UTC, "YYYY-MM-DD HH:MM:SS".
  function parseTime(value) { return value ? new Date(value.replace(' ', 'T') + (value.endsWith('Z') ? '' : 'Z')) : null; }
  function formatTime(value) {
    const date = parseTime(value);
    return date && !isNaN(date) ? date.toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' }) : '';
  }
  function host(url) { try { return new URL(url).hostname.replace(/^www\./, ''); } catch (e) { return url || ''; } }

  function pressGroup(group, attribute, onChange) {
    const buttons = [...group.querySelectorAll('button')];
    buttons.forEach((button) => button.addEventListener('click', () => {
      buttons.forEach((other) => other.setAttribute('aria-pressed', String(other === button)));
      onChange(button.dataset[attribute]);
    }));
  }

  async function busy(button, work) {
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    try { return await work(); } finally {
      button.disabled = false;
      button.removeAttribute('aria-busy');
    }
  }

  function linkRow(item, onRemove) {
    const label = body.dataset.host + '/' + item.slug;
    return el('li', { class: 'row' },
      el('div', { class: 'row-main' },
        el('a', { class: 'row-title', href: '/' + item.slug, target: '_blank', rel: 'noopener' }, label),
        el('span', { class: 'row-sub' }, item.title ? item.title + ', ' + host(item.url) : item.url || '')),
      el('div', { class: 'row-actions' },
        el('button', { type: 'button', class: 'link-button', onclick: () => copy(location.origin + '/' + item.slug) }, t('Copy')),
        el('a', { href: t('/stats/') + item.slug }, t('Stats')),
        item.token ? el('a', { href: t('/manage/') + item.slug }, t('Edit')) : null,
        onRemove ? el('button', { type: 'button', class: 'link-button', onclick: () => onRemove(item) }, t('Remove')) : null));
  }

  document.querySelectorAll('.nav a, .top-link').forEach((link) => {
    if (link.getAttribute('href') === location.pathname) link.setAttribute('aria-current', 'page');
  });
  document.querySelectorAll('time[datetime]').forEach((node) => {
    const local = formatTime(node.getAttribute('datetime'));
    if (local) node.textContent = local;
  });

  // The key of a secret note is in the fragment: keep it when the language changes.
  const language = byId('language');
  if (language) language.addEventListener('click', () => { language.hash = location.hash; });

  return { byId, el, t, count, locale, toast, showError, copy, api, prepare, create, store, download, parseTime, formatTime, host, pressGroup, busy, linkRow };
})();
