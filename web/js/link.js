'use strict';
(() => {
  const { byId, t, showError } = App;
  const dialog = byId('report'), slug = document.querySelector('[data-slug]').dataset.slug;
  byId('reportOpen').addEventListener('click', () => dialog.showModal());
  byId('reportCancel').addEventListener('click', () => dialog.close());
  byId('reportForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const reply = await App.busy(event.submitter || byId('reportOpen'), () => App.api('/api/report', { body: { slug, reason: byId('reason').value, details: byId('details').value.replace(/\s+/g, ' ').trim() } }));
    if (!reply.ok) { showError(byId('reportError'), reply.message); return; }
    dialog.close();
    byId('reportOpen').disabled = true;
    byId('reportOpen').textContent = t('Reported, thank you');
  });
})();
