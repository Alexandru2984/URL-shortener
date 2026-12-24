'use strict';
(() => {
  const { byId, t, el } = App;
  const root = byId('stats'), slug = root.dataset.slug, tip = byId('tip');
  const manage = App.store.token(slug);
  const number = new Intl.NumberFormat(App.locale);
  const visits = (n) => App.count(n, 'visit', 'visits');
  let days = 30;

  // ---- tooltip shared by every chart ----
  function describe(node, title, detail) {
    const show = () => {
      tip.replaceChildren(el('strong', {}, detail), el('span', {}, title));
      tip.hidden = false;
      const mark = node.getBoundingClientRect(), box = tip.getBoundingClientRect();
      tip.style.left = Math.max(8, Math.min(innerWidth - box.width - 8, mark.left + mark.width / 2 - box.width / 2)) + 'px';
      tip.style.top = (mark.top - box.height - 8 < 8 ? mark.bottom + 8 : mark.top - box.height - 8) + 'px';
    };
    node.addEventListener('pointerenter', show);
    node.addEventListener('pointerdown', show);
    node.addEventListener('pointerleave', () => { tip.hidden = true; });
    return node;
  }
  addEventListener('scroll', () => { tip.hidden = true; }, { passive: true });

  function table(caption, heads, rows) {
    return el('details', { class: 'data-table' }, el('summary', {}, t('Show as table')),
      el('div', { class: 'table' }, el('table', {}, el('caption', { class: 'sr' }, caption),
        el('thead', {}, el('tr', {}, ...heads.map((head) => el('th', { scope: 'col' }, head)))),
        el('tbody', {}, ...rows.map((row) => el('tr', {}, ...row.map((cell) => el('td', {}, String(cell)))))))));
  }

  function niceMax(value) {
    if (value <= 4) return 4;
    const base = 10 ** Math.floor(Math.log10(value));
    return [1, 2, 4, 5, 10].map((step) => step * base).find((step) => step >= value);
  }

  function drawDaily(data) {
    const known = new Map(data.daily.map((day) => [day.day, day]));
    const rows = [];
    for (let i = days - 1; i >= 0; i--) {
      const key = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      rows.push(known.get(key) || { day: key, visits: 0, unique: 0 });
    }
    const top = niceMax(Math.max(...rows.map((row) => row.visits)));
    const label = (key) => new Date(key + 'T12:00:00Z').toLocaleDateString(App.locale, { day: 'numeric', month: 'short', timeZone: 'UTC' });
    const bars = el('div', { class: 'bars' + (days > 30 ? ' dense' : '') }, ...rows.map((row) => {
      const fill = el('i');
      fill.style.height = (row.visits / top) * 100 + '%';
      return describe(el('div', { class: 'bar' }, fill), t('{0}, {1} unique', label(row.day), number.format(row.unique)), visits(row.visits));
    }));
    byId('daily').replaceChildren(
      el('div', { class: 'plot', 'aria-hidden': 'true' }, el('div', { class: 'axis' }, el('span', {}, number.format(top)), el('span', {}, number.format(top / 2)), el('span', {}, '0')), bars),
      el('div', { class: 'axis-x', 'aria-hidden': 'true' }, el('span', {}, label(rows[0].day)), el('span', {}, label(rows[Math.floor(rows.length / 2)].day)), el('span', {}, label(rows[rows.length - 1].day))),
      table(t('Visits per day'), [t('Day'), t('Visits'), t('Unique visitors')], rows.filter((row) => row.visits).map((row) => [row.day, row.visits, row.unique])));
  }

  function drawWeek(data) {
    // The server counts in UTC. Whole hours of offset are enough for a weekly picture.
    const shift = -Math.round(new Date().getTimezoneOffset() / 60);
    const local = new Array(168).fill(0);
    data.weekly.forEach((count, slot) => { local[(slot + shift + 168) % 168] += count; });
    const max = Math.max(...local);
    const names = [...Array(7)].map((_, day) => new Date(Date.UTC(2023, 0, 1 + day)).toLocaleDateString(App.locale, { weekday: 'short', timeZone: 'UTC' }));
    const order = [1, 2, 3, 4, 5, 6, 0];
    const grid = el('div', { class: 'week', 'aria-hidden': 'true' });
    for (const day of order) {
      grid.append(el('span', { class: 'week-day' }, names[day]));
      for (let hour = 0; hour < 24; hour++) {
        const count = local[day * 24 + hour];
        const level = count ? Math.max(1, Math.ceil((count / max) * 5)) : 0;
        grid.append(describe(el('i', { class: 'heat h' + level }), names[day] + ', ' + String(hour).padStart(2, '0') + ':00', visits(count)));
      }
    }
    grid.append(el('span'), ...[0, 6, 12, 18].map((hour) => el('span', { class: 'week-hour' }, String(hour).padStart(2, '0') + ':00')));
    const busiest = local.indexOf(max);
    byId('week').replaceChildren(
      el('p', { class: 'help' }, max ? t('Busiest: {0} at {1}, your time.', names[Math.floor(busiest / 24)], String(busiest % 24).padStart(2, '0') + ':00') : t('No visits in this period.')),
      grid,
      el('p', { class: 'scale', 'aria-hidden': 'true' }, t('Fewer'), ...[0, 1, 2, 3, 4, 5].map((level) => el('i', { class: 'heat h' + level })), t('More')),
      table(t('Visits by weekday and hour'), [t('Day'), t('Hour'), t('Visits')], order.flatMap((day) => local.slice(day * 24, day * 24 + 24).map((count, hour) => [names[day], hour + ':00', count])).filter((row) => row[2])));
  }

  function drawRanking(id, rows) {
    const max = Math.max(1, ...rows.map((row) => row[1]));
    byId(id).replaceChildren(rows.length ? el('ul', { class: 'ranking' }, ...rows.map(([name, count]) => {
      const fill = el('i');
      fill.style.width = (count / max) * 100 + '%';
      return el('li', {}, el('span', { class: 'rank-name' }, name), el('span', { class: 'rank-value' }, number.format(count)), el('span', { class: 'rank-bar', 'aria-hidden': 'true' }, fill));
    })) : el('p', { class: 'help' }, t('No visits in this period.')));
  }

  const regions = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(App.locale, { type: 'region' }) : null;
  function country(code) {
    if (code === 'XX' || code === 'T1') return code === 'T1' ? t('Tor network') : t('Unknown');
    try { return regions ? regions.of(code) : code; } catch (e) { return code; }
  }
  const deviceNames = { mobile: t('Phones'), desktop: t('Computers'), tablet: t('Tablets'), bot: t('Bots'), unknown: t('Unknown') };
  const states = { active: t('Active'), expired: t('Expired'), disabled: t('Switched off'), scheduled: t('Not open yet'), limit_reached: t('All clicks used') };

  function render(data) {
    const range = data.daily.reduce((sum, day) => sum + day.visits, 0);
    const tiles = [[t('Visits, all time'), number.format(data.total_visits)], [t('Unique visitors'), number.format(data.unique_visitors)], [t('Visits, last {0} days', days), number.format(range)]];
    tiles.push(data.remaining_clicks === null ? [t('State'), states[data.status] || data.status] : [t('Clicks left'), number.format(data.remaining_clicks)]);
    byId('tiles').replaceChildren(...tiles.map(([name, value]) => el('div', {}, el('dt', {}, name), el('dd', {}, value))));
    byId('summary').textContent = [data.title, data.target_domain ? t('Goes to {0}', data.target_domain) : data.has_password ? t('Password required') : '', t('Created {0}', App.formatTime(data.created_at))].filter(Boolean).join('. ');
    drawDaily(data);
    drawWeek(data);
    drawRanking('referrers', data.referrers.map((row) => [row.domain === 'direct' ? t('Direct or unknown') : row.domain, row.visits]));
    drawRanking('countries', data.countries.map((row) => [country(row.country), row.visits]));
    drawRanking('devices', Object.entries(data.devices).sort((a, b) => b[1] - a[1]).map(([name, count]) => [deviceNames[name] || name, count]));
    byId('content').hidden = false;
  }

  let previous = '';
  async function load() {
    const wanted = days;
    const reply = await App.api('/api/stats/' + slug + '?days=' + wanted, { manage });
    if (wanted !== days) return;
    if (!reply.ok) {
      if (previous && reply.status !== 403) { byId('live').textContent = t('Not updating right now'); return; }
      byId('content').hidden = true;
      byId('summary').textContent = reply.status === 403 ? t('These statistics are private.') : t('Statistics are not available.');
      App.showError(byId('error'), reply.status === 403 ? t('Only the owner can see them, in the browser that created the link.') : reply.message);
      return;
    }
    byId('live').textContent = t('Updates every 15 seconds');
    const snapshot = wanted + JSON.stringify(reply.data);
    if (snapshot !== previous) { previous = snapshot; render(reply.data); }
  }

  App.pressGroup(root.querySelector('.switch'), 'days', (value) => { days = Number(value); load(); });
  byId('csv').addEventListener('click', async () => {
    const reply = await App.api('/api/stats/' + slug + '/export.csv', { manage, raw: true });
    if (reply.ok) App.download('statistics-' + slug + '.csv', await reply.data.blob());
    else App.toast(reply.message);
  });
  setInterval(() => { if (!document.hidden) load(); }, 15000);
  load();
})();
