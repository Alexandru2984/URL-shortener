// Drives the real binary with a real browser. Starts one private and one public
// instance on free ports with throwaway data. Set CHROME to use another browser.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import jsqr from 'jsqr';
import { chromium } from 'playwright-core';

const BINARY = fileURLToPath(new URL('../../bin/shortener', import.meta.url));
const KEY = 'browser-test-key-0000000000000000000000';
const decodeQr = jsqr.default ?? jsqr;
let browser;

before(async () => {
  const chrome = process.env.CHROME;
  browser = await chromium.launch(chrome ? { executablePath: chrome } : { channel: 'chrome' });
});
after(() => browser?.close());

async function freePort() {
  const probe = createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const { port } = probe.address();
  probe.close();
  await once(probe, 'close');
  return port;
}

async function startServer(publicMode) {
  const port = await freePort();
  const cwd = await mkdtemp(join(tmpdir(), 'shortener-browser-'));
  const base = `http://localhost:${port}`;
  await writeFile(join(cwd, 'threats.txt'), 'phish.test\n');
  const env = {
    PATH: process.env.PATH, PORT: String(port), BIND_ADDRESS: '127.0.0.1', BASE_URL: base,
    API_KEY: KEY, ANALYTICS_HMAC_KEY: 'browser-test-hmac', PUBLIC_SHORTEN: publicMode ? '1' : '0',
    THREAT_LIST_FILE: join(cwd, 'threats.txt'),
  };
  const child = spawn(BINARY, { cwd, env, stdio: 'ignore' });
  const exited = once(child, 'exit');
  const stop = async () => {
    child.kill('SIGTERM');
    await exited;
    await rm(cwd, { recursive: true });
  };
  for (let i = 0; i < 100; i++) {
    const up = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.ok, () => false);
    if (up) return { base, stop };
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await stop();
  throw new Error('The server did not start');
}

async function post(base, path, body) {
  const reply = await fetch(base + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': KEY }, body: JSON.stringify(body),
  });
  assert.ok(reply.ok, `${path} answered ${reply.status}`);
  return reply.json();
}

// Runs `body` in a fresh browser profile. Any script error, CSP violation or failed request
// fails the test, except the HTTP statuses that the test expects.
async function inBrowser(base, body, { expected = [], ...options } = {}) {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, ...options,
  });
  const problems = [];
  const open = async (path) => {
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('dialog', (dialog) => dialog.accept());
    page.on('pageerror', (error) => problems.push(`${path}: ${error.message}`));
    page.on('console', (message) => {
      if (!['error', 'warning'].includes(message.type())) return;
      const text = message.text();
      if (!expected.some((status) => text.includes(`status of ${status} `))) problems.push(`${path}: ${text}`);
    });
    await page.goto(base + path, { waitUntil: 'networkidle' });
    return page;
  };
  try {
    await body(open);
    assert.deepEqual(problems, []);
  } finally {
    await context.close();
  }
}

async function readQr(page, source) {
  const size = 420;
  const encoded = await page.evaluate(async ([src, side]) => {
    const image = new Image();
    image.src = src;
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = side;
    const context = canvas.getContext('2d');
    context.drawImage(image, 0, 0, side, side);
    const { data } = context.getImageData(0, 0, side, side);
    let red = '';
    for (let i = 0; i < data.length; i += 4) red += String.fromCharCode(data[i]);
    return btoa(red);
  }, [source, size]);
  const pixels = new Uint8ClampedArray(size * size * 4).fill(255);
  Buffer.from(encoded, 'base64').forEach((value, i) => pixels.fill(value, i * 4, i * 4 + 3));
  return decodeQr(pixels, size, size)?.data;
}

// The preview redraws shortly after typing stops, so poll until it shows the new content.
async function expectQr(page, content) {
  let seen;
  for (let i = 0; i < 40; i++) {
    const source = await page.getAttribute('#qrImage', 'src');
    seen = source ? await readQr(page, source) : undefined;
    if (seen === content) return;
    await page.waitForTimeout(150);
  }
  assert.equal(seen, content);
}

describe('private instance', { concurrency: 3 }, () => {
  let server;
  let made;
  before(async () => {
    server = await startServer(false);
    made = await post(server.base, '/shorten', {
      url: 'https://example.org/target', custom_slug: 'locked', title: 'Quarterly report', password: 'open sesame',
    });
    await post(server.base, '/shorten', { url: 'https://example.org/shop', custom_slug: 'shop', title: 'Our shop', tags: 'bio-studio' });
    await post(server.base, '/shorten', { url: 'https://example.org/hold', custom_slug: 'hold', interstitial: true });
  });
  after(() => server?.stop());

  for (const [name, width, colorScheme] of [['small phone', 320, 'light'], ['phone', 360, 'light'], ['tablet', 820, 'dark'], ['desktop', 1280, 'light']]) {
    test(`every page fits a ${name}`, () => inBrowser(server.base, async (open) => {
      const paths = ['/', '/ro', '/ro/generator-cod-qr', '/ro/verificare-link', '/rules', '/qr-code-generator', '/secret-note', '/link-checker', '/docs', '/privacy', '/links', '/admin',
        '/locked', '/hold', '/inspect/shop', '/stats/shop', '/manage/shop', '/bio/studio', '/nothing-here'];
      const check = async (path) => {
        const page = await open(path);
        const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        assert.equal(extra, 0, `${path} scrolls sideways by ${extra}px`);
        assert.equal(await page.locator('h1').count(), 1, `${path} needs one main heading`);
        await page.close();
      };
      while (paths.length) await Promise.all(paths.splice(0, 5).map(check));
    }, { viewport: { width, height: 800 }, isMobile: width < 900, hasTouch: width < 900, colorScheme, expected: [404] }));
  }

  test('creating links needs an access token', () => inBrowser(server.base, async (open) => {
    const page = await open('/');
    await page.fill('#url', 'https://example.org/x');
    await page.click('#submit');
    assert.match(await page.textContent('#error'), /access token/);
    const { token } = await post(server.base, '/api/admin/tokens', { name: 'browser', ttl_days: 1 });
    await page.fill('#token', token);
    await page.click('#submit');
    await page.waitForSelector('.ticket-result');
    await page.click('[data-mode=many]');
    await page.fill('#urls', 'https://example.org/1\nhttps://example.org/2');
    await page.fill('#manyToken', token);
    await page.click('#many [type=submit]');
    await page.waitForSelector('#manyResult li');
    const rows = await page.locator('#manyResult li').allInnerTexts();
    assert.equal(rows.length, 3);
    assert.match(rows[0], /example\.org\/1/);
    assert.match(rows[1], /example\.org\/2/);
    assert.equal(rows[2], 'Copy all');
  }));

  test('a password opens a protected link', () => inBrowser(server.base, async (open) => {
    const page = await open('/locked');
    await page.route('https://example.org/**', (route) => route.fulfill({ body: 'arrived' }));
    await page.fill('#password', 'wrong');
    await page.click('#unlock button');
    await page.waitForSelector('#error:not([hidden])');
    assert.match(await page.textContent('#error'), /Wrong/);
    await page.fill('#password', 'open sesame');
    await page.click('#unlock button');
    await page.waitForURL('https://example.org/target');
  }, { expected: [401] }));

  test('the management key edits a link and leaves the address bar', () => inBrowser(server.base, async (open) => {
    const page = await open(`/manage/locked#${made.manage_token}`);
    await page.waitForSelector('#form:not([hidden])');
    assert.ok(!page.url().includes('#'));
    await page.fill('#title', 'Renamed report');
    await page.click('#form [type=submit]');
    await page.waitForSelector('.toast.show');
    const list = await open('/links');
    assert.match(await list.textContent('#list'), /Renamed report/);
  }));

  test('a report reaches the administrator', () => inBrowser(server.base, async (open) => {
    const visitor = await open('/inspect/shop');
    await visitor.click('#reportOpen');
    await visitor.fill('#details', 'Sends unwanted mail');
    await visitor.click('#reportForm [type=submit]');
    await visitor.waitForFunction(() => document.querySelector('#reportOpen').disabled);

    const admin = await open('/admin');
    await admin.fill('#key', 'not the key');
    await admin.click('#loginForm button');
    await admin.waitForSelector('#loginError:not([hidden])');
    await admin.fill('#key', KEY);
    await admin.click('#loginForm button');
    await admin.waitForSelector('#panel:not([hidden])');
    await admin.click('[data-tab=reports]');
    await admin.waitForFunction(() => /unwanted mail/.test(document.querySelector('#reportRows').textContent));
    for (const tab of ['tokens', 'domains', 'audit', 'system']) {
      await admin.click(`[data-tab=${tab}]`);
      await admin.waitForSelector(`[data-panel=${tab}]:not([hidden])`);
    }
    await admin.waitForFunction(() => /shortener_/.test(document.querySelector('#metrics').textContent));
  }, { expected: [401] }));
});

describe('public instance', { concurrency: 3 }, () => {
  let server;
  before(async () => { server = await startServer(true); });
  after(() => server?.stop());

  test('a visitor creates a one-click link', () => inBrowser(server.base, async (open) => {
    const page = await open('/');
    await page.fill('#url', 'https://example.org/once');
    await page.click('#options > summary');
    await page.check('#words');
    await page.fill('[name=max_clicks]', '1');
    await page.click('#submit');
    await page.waitForSelector('.ticket-result');
    const href = await page.getAttribute('.result-link', 'href');
    assert.match(href, /\/[a-z]+-[a-z]+-\d+$/);
    assert.equal((await fetch(href, { redirect: 'manual' })).status, 302);
    assert.equal((await fetch(href, { redirect: 'manual' })).status, 410);
  }));

  test('a secret note opens once', () => inBrowser(server.base, async (open) => {
    const text = 'Parolă: țăști 🔑 <b>x</b>';
    const page = await open('/secret-note');
    await page.fill('#note', text);
    await page.click('#noteForm [type=submit]');
    await page.waitForSelector('#noteResult pre');
    const link = await page.textContent('#noteResult pre');
    assert.match(link, /\/n\/[\w-]{22}#[\w-]{43}$/);
    const path = link.replace(server.base, '');
    const reader = await open(path);
    await reader.click('#noteReveal');
    await reader.waitForSelector('#noteBody:not([hidden])');
    assert.equal(await reader.textContent('#noteBody'), text);
    const late = await open(path);
    await late.click('#noteReveal');
    await late.waitForSelector('#noteError:not([hidden])');
  }, { expected: [410] }));

  test('the link checker explains what is wrong', () => inBrowser(server.base, async (open) => {
    const sent = [];
    const page = await open('/link-checker');
    page.on('request', (request) => { if (request.url().endsWith('/api/check')) sent.push(request.postData()); });
    const check = async (link) => {
      await page.evaluate(() => document.querySelector('#verdict').replaceChildren());
      await page.fill('#link', link);
      await page.click('#checkForm [type=submit]');
      await page.waitForSelector('.ticket-check');
      return page.innerText('#verdict');
    };
    assert.match(await check('https://login.phish.test/a?session=private'), /Do not open this link[^]*phish\.test is on the list/);
    assert.match(await check('hxxps://example[.]com/page'), /Nothing suspicious found[^]*Not among 1 known sites/);
    assert.match(await check('https://paypal.com@evil.test/'), /decoy[^]*evil\.test/);
    assert.match(await check('paypal-login.test'), /contains “paypal”/);
    assert.match(await check('https://www.paypal.com/signin'), /Nothing suspicious/);
    assert.match(await check('http://203.0.113.9:8080/'), /number instead of a name[^]*unusual port[^]*not encrypted/);
    assert.match(await check('https://раypal.com/'), /another alphabet/);
    assert.match(await check('https://bit.ly/abc'), /short link/);
    assert.match(await check('javascript:alert(1)'), /carries code/);
    assert.match(await check('https://example.com/?a=1&utm_source=x&fbclid=y'), /utm_source, fbclid/);
    assert.equal(await page.getAttribute('.ticket-check a.button', 'href'), `/#url=${encodeURIComponent('https://example.com/?a=1')}`);
    assert.ok(sent.length >= 9 && sent.every((body) => /^\{"host":"[^"/?]+"\}$/.test(body)), 'only the host name may leave the browser');
    await page.click('.ticket-check a.button');
    await page.waitForFunction(() => document.querySelector('#url')?.value === 'https://example.com/?a=1');
    await page.fill('#checkInput', 'https://login.phish.test/x');
    await page.click('#check button');
    await page.waitForSelector('.ticket-check .bad');
    assert.ok(!page.url().includes('phish'));
  }));

  test('the site works in Romanian', () => inBrowser(server.base, async (open) => {
    // The home page keeps its address in each language; the visitor switches from the header.
    const page = await open('/');
    assert.equal(await page.getAttribute('html', 'lang'), 'en');
    await page.click('#language');
    await page.waitForURL(server.base + '/ro');
    await page.click('#submit');
    assert.equal(await page.textContent('#error'), 'Lipește întâi un link.');
    await page.fill('#url', 'https://example.org/romana');
    await page.click('#submit');
    await page.waitForSelector('.ticket-result');
    assert.match(await page.innerText('.ticket-result'), /linkul tău scurt/i);
    // The navigation at the bottom must not cover the new link.
    await page.waitForFunction(() => document.querySelector('.ticket-result').getBoundingClientRect().bottom <= document.querySelector('.nav').getBoundingClientRect().top);
    const slug = (await page.getAttribute('.result-link', 'href')).split('/').pop();
    for (let i = 0; i < 2; i++) await fetch(`${server.base}/${slug}`, { redirect: 'manual' });

    await page.click('.ticket-links a[href^="/ro/stats/"]');
    await page.waitForSelector('#content:not([hidden])');
    assert.match(await page.innerText('#tiles'), /vizite în total/i);
    await page.goto(`${server.base}/ro/manage/${slug}`);
    await page.waitForFunction(() => document.querySelector('#summary').textContent.startsWith('2 vizite, începând cu'));
    // Messages of the API are translated too.
    await page.fill('#url', 'https://login.phish.test/');
    await page.click('#form [type=submit]');
    await page.waitForSelector('#error:not([hidden])');
    assert.equal(await page.textContent('#error'), 'Destinația apare pe o listă de site-uri de phishing');

    // Three plural forms, and the switch back to English from a page that has no fixed language.
    assert.deepEqual(await page.evaluate(() => [1, 2, 19, 20, 101, 120].map((n) => App.count(n, 'link', 'links'))),
      ['1 link', '2 linkuri', '19 linkuri', '20 de linkuri', '101 linkuri', '120 de linkuri']);
    await page.click('#language');
    await page.waitForURL(`${server.base}/manage/${slug}?lang=en`);
    await page.waitForFunction(() => document.querySelector('#summary').textContent.startsWith('2 visits since'));
  }, { locale: 'ro-RO', expected: [400] }));

  test('changing the language keeps the key of a note', () => inBrowser(server.base, async (open) => {
    const page = await open('/secret-note');
    await page.fill('#note', 'cod: 1234');
    await page.click('#noteForm [type=submit]');
    const link = await page.textContent('#noteResult pre');
    const reader = await open(link.replace(server.base, ''));
    assert.match(await reader.textContent('h1'), /Cineva ți-a trimis/);
    await reader.click('#language');
    await reader.waitForFunction(() => document.documentElement.lang === 'en');
    await reader.click('#noteReveal');
    await reader.waitForSelector('#noteBody:not([hidden])');
    assert.equal(await reader.textContent('#noteBody'), 'cod: 1234');
  }, { locale: 'ro-RO' }));

  test('a reported link warns first and can still be opened', () => inBrowser(server.base, async (open) => {
    const page = await open('/');
    await page.fill('#url', 'https://example.test/reported');
    await page.click('#submit');
    await page.waitForSelector('.ticket-result');
    const href = await page.getAttribute('.result-link', 'href');
    const path = href.replace(server.base, '');
    const inspect = await open(path + '+');
    await inspect.click('#reportOpen');
    await inspect.click('#reportForm [type=submit]');
    await inspect.waitForFunction(() => document.querySelector('#reportOpen').disabled);
    const visitor = await open(path + '?direct=1');
    assert.match(await visitor.innerText('main'), /someone reported this link/i);
    const [answer] = await Promise.all([
      visitor.waitForResponse((reply) => reply.url().endsWith(path + '?direct=1')),
visitor.click('main a.button', { noWaitAfter: true }),
    ]);
    assert.equal(answer.status(), 302);
  }));

  test('QR codes can be scanned', () => inBrowser(server.base, async (open) => {
    const page = await open('/qr-code-generator');
    await page.fill('#qrLink', 'https://example.org/spring');
    await expectQr(page, 'https://example.org/spring');
    await page.selectOption('#shape', 'dots');
    await page.fill('#qrLink', 'https://example.org/dotted');
    await expectQr(page, 'https://example.org/dotted');
    await page.click('[data-kind=wifi]');
    await page.fill('#ssid', 'Casa; mea');
    await page.fill('#wifiPassword', 'a:b"c');
    const wifi = 'WIFI:T:WPA;S:Casa\\; mea;P:a\\:b\\"c;;';
    await expectQr(page, wifi);
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#qrPng')]);
    const png = await readFile(await download.path());
    assert.equal(await readQr(page, `data:image/png;base64,${png.toString('base64')}`), wifi);
  }));
});
