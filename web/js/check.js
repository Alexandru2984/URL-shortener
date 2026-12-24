'use strict';
(() => {
  const { byId, el, showError } = App;
  const input = byId('link'), error = byId('checkError'), verdict = byId('verdict');
  const brands = ['amazon', 'anaf', 'binance', 'coinbase', 'dhl', 'emag', 'facebook', 'fancourier', 'google', 'instagram',
    'metamask', 'microsoft', 'netflix', 'olx', 'paypal', 'revolut', 'steam', 'whatsapp'];
  const tracking = /^(utm_\w+|fbclid|gclid|gbraid|wbraid|dclid|msclkid|yclid|igshid|igsh|mc_cid|mc_eid|_hsenc|_hsmi|mkt_tok|vero_id|ttclid|twclid|li_fat_id|srsltid)$/i;

  // Accepts what people copy from messages, including "hxxps://example[.]com".
  function parse(text) {
    const value = text.trim().replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)/g, '.');
    if (/^(javascript|data|vbscript|file|blob):/i.test(value)) return { script: true };
    try {
      const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : 'https://' + value);
      return /^https?:$/.test(url.protocol) && (url.hostname.includes('.') || url.hostname.startsWith('[')) ? { url } : null;
    } catch (e) {
      return null;
    }
  }

  function warnings(url) {
    const host = url.hostname.replace(/\.$/, ''), found = [];
    if (url.username || url.password) found.push('The text before the @ sign is a decoy. The link opens ' + host + '.');
    if (/^[\d.]+$/.test(host) || host.startsWith('[')) found.push('The site has a number instead of a name. Companies almost never send links like this.');
    if (/(^|\.)xn--/.test(host)) found.push('The name uses letters from another alphabet. Some look exactly like Latin letters.');
    if (url.port) found.push('The address uses an unusual port, ' + url.port + '.');
    if (url.protocol === 'http:') found.push('The connection is not encrypted. Do not type a password or a card number there.');
    if (host.split('.').length > 4) found.push('The name has many parts. Read it from the right: only the end tells who owns the site.');
    const brand = brands.find((name) => host.split(/[.-]/).includes(name));
    if (brand && !new RegExp('(^|\\.)' + brand + '\\.([a-z]{2,6}|(com|co|org|net)\\.[a-z]{2})$').test(host)) {
      found.push('The name contains “' + brand + '”, but this is not its official address.');
    }
    return found;
  }

  function withoutTracking(url) {
    const clean = new URL(url);
    const removed = [...new Set([...clean.searchParams.keys()].filter((name) => tracking.test(name)))];
    removed.forEach((name) => clean.searchParams.delete(name));
    return removed.length ? { href: clean.href, removed } : null;
  }

  function show(title, bad, url, notes, facts, buttons) {
    verdict.replaceChildren(el('article', { class: 'ticket ticket-result ticket-check' },
      el('div', { class: 'ticket-main' },
        el('h2', { class: bad ? 'bad' : null }, title),
        url ? el('p', { class: 'kicker' }, 'This link opens') : null,
        url ? el('p', { class: 'checked' }, url.hostname) : null,
        url ? el('p', { class: 'address' }, url.href) : null,
        notes.length ? el('ul', { class: 'notes' }, ...notes.map((note) => el('li', {}, note))) : null,
        facts.length ? el('dl', { class: 'facts' }, ...facts.map(([name, value]) => el('div', {}, el('dt', {}, name), el('dd', {}, value)))) : null,
        buttons.length ? el('div', { class: 'button-row' }, ...buttons) : null)));
  }

  async function check(text) {
    showError(error, '');
    const parsed = parse(text);
    if (!parsed) { verdict.replaceChildren(); showError(error, 'This does not look like a web address. Paste the whole link.'); input.focus(); return; }
    if (parsed.script) { show('Do not open this link', true, null, ['It does not lead to a site. It carries code or a file that runs on your device.'], [], []); return; }
    const { url } = parsed;
    const own = url.pathname.match(/^\/([A-Za-z0-9-]{1,31})\+?$/);
    if (url.host === location.host && own) { location.href = '/inspect/' + own[1]; return; }

    const reply = await App.busy(byId('checkForm').querySelector('[type=submit]'), () => App.api('/api/check', { body: { host: url.hostname } }));
    const notes = warnings(url), facts = [], buttons = [];
    if (reply.ok) {
      const data = reply.data, known = data.known_sites.toLocaleString('en');
      if (data.listed) notes.unshift(data.matched + ' is on the list of known phishing sites.');
      if (data.shortener) notes.unshift('This is a short link. The real address stays hidden until you open it.');
      if (data.known_sites) {
        facts.push(['Phishing list', data.listed ? 'Listed' : 'Not among ' + known + ' known sites']);
        facts.push(['List updated', new Date(data.list_updated_at).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })]);
      }
    }
    const clean = withoutTracking(url), listed = reply.ok && reply.data.listed;
    if (clean) {
      facts.push(['Tracking codes', clean.removed.join(', ')]);
      if (!listed) buttons.push(el('button', { class: 'button', type: 'button', onclick: () => App.copy(clean.href, 'Copied without tracking codes') }, 'Copy without tracking'));
    }
    if (!listed) buttons.push(el('a', { class: 'button quiet', href: '/#url=' + encodeURIComponent(clean ? clean.href : url.href) }, 'Shorten it'));
    const unchecked = !reply.ok || !reply.data.known_sites;
    if (unchecked) notes.push(reply.ok ? 'The list of phishing sites is not available right now, so only the address was checked.' : 'The list of phishing sites could not be reached: ' + reply.message);
    show(listed ? 'Do not open this link' : notes.length > (unchecked ? 1 : 0) ? 'Be careful with this one' : unchecked ? 'Only partly checked' : 'Nothing suspicious found',
      listed, url, notes, facts, buttons);
  }

  byId('checkForm').addEventListener('submit', (event) => { event.preventDefault(); check(input.value); });
  // The home page passes the link after "#", so it does not reach the server or its logs.
  let passed = '';
  try { passed = decodeURIComponent(location.hash.slice(1)); } catch (e) { /* not a passed link */ }
  if (passed) { history.replaceState(null, '', location.pathname); input.value = passed; check(passed); }
})();
