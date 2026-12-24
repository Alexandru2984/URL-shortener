'use strict';
(() => {
  const { byId, el, t, showError } = App;
  const encode = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const decode = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const form = byId('noteForm');

  if (form) {
    const isPublic = document.body.dataset.public === '1';
    const note = byId('note'), box = byId('noteError');
    const size = () => new TextEncoder().encode(note.value).length;
    byId('noteTokenRow').hidden = isPublic;
    if (isPublic) form.addEventListener('focusin', App.prepare, { once: true });
    note.addEventListener('input', () => { byId('noteCount').textContent = t('{0} of 5,000 bytes.', size().toLocaleString(App.locale)); });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      showError(box, '');
      if (!note.value.trim()) { showError(box, t('Write something first.')); note.focus(); return; }
      if (size() > 5000) { showError(box, t('The note is too long. Shorten it to 5,000 bytes.')); return; }
      const token = byId('noteToken').value.trim();
      if (!isPublic && !token) { showError(box, t('Enter your access token to create a note.')); byId('noteToken').focus(); return; }
      const ttl = Number(byId('noteTtl').value);
      await App.busy(event.submitter || form.querySelector('[type=submit]'), async () => {
        const raw = crypto.getRandomValues(new Uint8Array(32)), nonce = crypto.getRandomValues(new Uint8Array(12));
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
        const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, new TextEncoder().encode(note.value)));
        const reply = await App.create('/api/notes', { ciphertext: encode(nonce) + '.' + encode(sealed), ttl_hours: ttl }, token);
        if (!reply.ok) { showError(box, reply.status === 401 ? t('This access token is not valid.') : reply.message); return; }
        const link = location.origin + '/n/' + reply.data.id + '#' + encode(raw);
        form.hidden = true;
        note.value = '';
        byId('noteResult').replaceChildren(el('section', { class: 'card message' },
          el('h2', {}, t('Your note is ready')),
          el('p', {}, t('Send this link. It opens once, then the note is gone.')),
          el('pre', { class: 'secret' }, link),
          el('div', { class: 'button-row' },
            el('button', { class: 'button', type: 'button', onclick: () => App.copy(link, t('Link copied')) }, t('Copy link')),
            navigator.share ? el('button', { class: 'button quiet', type: 'button', onclick: () => navigator.share({ url: link }).catch(() => {}) }, t('Share')) : null,
            el('button', { class: 'button quiet', type: 'button', onclick: () => location.reload() }, t('Write another')))));
      });
    });
    return;
  }

  const section = byId('noteOpen');
  const box = byId('noteError'), reveal = byId('noteReveal');
  const secret = location.hash.slice(1);
  if (!/^[A-Za-z0-9_-]{43}$/.test(secret)) {
    showError(box, t('The link is not complete. The part after # is missing, so the note cannot be read. Ask for the whole link.'));
    reveal.hidden = true;
    return;
  }
  reveal.addEventListener('click', () => App.busy(reveal, async () => {
    // Import the key first: a note must not be deleted by a browser that cannot read it.
    let key;
    try {
      key = await crypto.subtle.importKey('raw', decode(secret), 'AES-GCM', false, ['decrypt']);
    } catch (e) { showError(box, t('This browser cannot open the note. Try another one.')); return; }
    const reply = await App.api('/api/notes/' + section.dataset.id + '/open', { body: {} });
    if (!reply.ok) {
      showError(box, reply.message);
      if (reply.status === 410) reveal.hidden = true;
      return;
    }
    reveal.hidden = true;
    history.replaceState(null, '', location.pathname);
    try {
      const [nonce, sealed] = reply.data.ciphertext.split('.');
      const text = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(nonce) }, key, decode(sealed)));
      byId('noteBody').textContent = text;
      byId('noteBody').hidden = false;
      byId('noteCopy').hidden = false;
      byId('noteCopy').addEventListener('click', () => App.copy(text));
      byId('noteText').textContent = t('This is the only time it can be shown. Save it before you close the page.');
    } catch (e) { showError(box, t('The key in the link is wrong, so the note could not be decrypted.')); }
  }));
})();
