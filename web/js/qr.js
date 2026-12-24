'use strict';
(() => {
  const { byId, t, showError } = App;
  const form = byId('qrForm'), image = byId('qrImage');
  let kind = 'link';

  App.pressGroup(form.querySelector('.switch'), 'kind', (value) => {
    kind = value;
    form.querySelectorAll('[data-pane]').forEach((pane) => { pane.hidden = pane.dataset.pane !== kind; });
    update();
  });

  const escapeWifi = (text) => text.replace(/([\\;,":])/g, '\\$1');
  const escapeCard = (text) => text.replace(/([\\;,])/g, '\\$1');
  const value = (id) => byId(id).value.trim();

  function content() {
    if (kind === 'link') return value('qrLink');
    if (kind === 'text') return byId('qrText').value;
    if (kind === 'wifi') {
      if (!byId('ssid').value) return '';
      const password = byId('wifiPassword').value;
      return 'WIFI:T:' + (password ? 'WPA' : 'nopass') + ';S:' + escapeWifi(byId('ssid').value) + ';' +
        (password ? 'P:' + escapeWifi(password) + ';' : '') + (byId('wifiHidden').checked ? 'H:true;' : '') + ';';
    }
    if (!value('cName')) return '';
    const lines = ['BEGIN:VCARD', 'VERSION:3.0', 'N:' + escapeCard(value('cName')) + ';;;;', 'FN:' + escapeCard(value('cName'))];
    if (value('cOrg')) lines.push('ORG:' + escapeCard(value('cOrg')));
    if (value('cPhone')) lines.push('TEL:' + escapeCard(value('cPhone')));
    if (value('cMail')) lines.push('EMAIL:' + escapeCard(value('cMail')));
    if (value('cUrl')) lines.push('URL:' + value('cUrl'));
    return lines.concat('END:VCARD').join('\n');
  }

  function luminance(hex) {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  function warn() {
    const front = luminance(byId('fg').value), back = luminance(byId('bg').value);
    const ratio = (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05);
    showError(byId('qrWarning'), ratio < 4 ? t('These colors are too close. Many phones will not read the code.') : front > back ? t('Light on dark: some cameras will not read it. Test before printing.') : '');
  }

  const options = (format) => ({ text: content(), format, ecc: value('ecc'), shape: value('shape'), fg: byId('fg').value, bg: byId('bg').value, size: '1024' });
  let latest = 0;
  async function draw() {
    warn();
    const text = content(), turn = ++latest;
    const sample = !text;
    const reply = await App.api('/api/qr', { raw: true, body: { ...options('svg'), text: text || location.origin } });
    if (turn !== latest) return;
    showError(byId('qrError'), reply.ok ? '' : reply.message);
    if (!reply.ok) return;
    const svg = await reply.data.text();
    if (turn !== latest) return;
    image.src = 'data:image/svg+xml,' + encodeURIComponent(svg);
    byId('qrBox').classList.toggle('sample', sample);
    byId('qrPng').disabled = byId('qrSvg').disabled = sample;
  }
  let timer = 0;
  function update() { clearTimeout(timer); timer = setTimeout(draw, 250); }

  async function save(format) {
    const reply = await App.api('/api/qr', { raw: true, body: options(format) });
    if (!reply.ok) { showError(byId('qrError'), reply.message); return; }
    App.download('qr-code.' + format, await reply.data.blob());
  }
  form.addEventListener('input', update);
  form.addEventListener('submit', (event) => event.preventDefault());
  byId('qrPng').addEventListener('click', () => save('png'));
  byId('qrSvg').addEventListener('click', () => save('svg'));
  draw();
})();
