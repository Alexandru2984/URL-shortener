'use strict';
(() => {
  const { t } = App;
  const form = App.byId('unlock'), input = App.byId('password'), box = App.byId('error');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    App.showError(box, '');
    const reply = await App.busy(form.querySelector('button'), () => App.api('/unlock/' + form.dataset.slug, { body: { password: input.value } }));
    if (reply.ok && reply.data && /^https?:\/\//i.test(reply.data.url)) { location.assign(reply.data.url); return; }
    App.showError(box, reply.status === 401 ? t('Wrong password. Try again.') : reply.message);
    input.select();
  });
})();
