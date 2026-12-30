const assert = require('node:assert/strict');
const { createHash, createPublicKey, randomBytes, verify } = require('node:crypto');
const { chromium } = require('@playwright/test');

// Output only fixed stage names: browser errors can contain callback URLs.
let stage = 'setup';
(async () => {
  const { PERO_BROWSER_URL: base, RP_ORIGIN: rp, RP_USER: user } = process.env;
  for (const origin of [base, rp]) assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const random = () => randomBytes(32).toString('base64url');
  const state = random(), nonce = random(), verifier = random();
  const client_id = 'release-client', redirect_uri = `${rp}/callback`;
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ locale: 'zh-CN' });
    const page = await context.newPage();
    const post = async (endpoint, form) => {
      const response = await context.request.post(`${base}/api/oauth2/${endpoint}`, {
        maxRedirects: 0, form: { client_id, client_secret: process.env.RP_SECRET, ...form },
      });
      assert.equal(response.status(), 200);
      if (endpoint !== 'revoke') return response.json();
    };
    stage = 'login';
    const query = new URLSearchParams({
      client_id, redirect_uri, state, nonce, response_type: 'code', scope: 'openid',
      code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    });
    await page.goto(`${base}/oauth2/authorize?${query}`);
    await page.locator('[name=identifier]').fill('release_user');
    await page.locator('[name=password]').fill(process.env.RP_PASSWORD);
    await page.locator('form button[type=submit]').click();
    stage = 'consent';
    await page.getByRole('button', { name: '允许访问' }).click();
    stage = 'callback';
    await page.getByText('RP callback').waitFor();
    const callback = new URL(page.url());
    assert.equal(callback.origin + callback.pathname, redirect_uri);
    assert.equal(callback.searchParams.get('state'), state);
    const code = callback.searchParams.get('code');
    assert.ok(code);
    stage = 'exchange';
    const first = await post('token', { grant_type: 'authorization_code', redirect_uri, code, code_verifier: verifier });
    const [header, payload, signature] = first.id_token.split('.');
    const decode = (part) => JSON.parse(Buffer.from(part, 'base64url'));
    const { keys } = await (await context.request.get(`${base}/api/oauth2/jwks`)).json();
    const key = keys.find((k) => k.kid === decode(header).kid);
    assert.equal(decode(header).alg, 'RS256');
    assert.ok(verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), createPublicKey({ key, format: 'jwk' }), Buffer.from(signature, 'base64url')));
    const claims = decode(payload);
    assert.equal(claims.iss, base);
    assert.equal(claims.sub, user);
    assert.equal(claims.nonce, nonce);
    assert.ok([claims.aud].flat().includes(client_id));
    assert.ok(claims.exp > Date.now() / 1000);
    stage = 'refresh';
    const inspect = (token) => post('introspect', { token });
    assert.equal((await inspect(first.access_token)).active, true);
    const next = await post('token', { grant_type: 'refresh_token', refresh_token: first.refresh_token });
    assert.ok(next.refresh_token && next.refresh_token !== first.refresh_token);
    const access = await inspect(next.access_token);
    assert.equal(access.active, true);
    assert.equal(access.sub, user);
    assert.equal(access.client_id, client_id);
    stage = 'revocation';
    await post('revoke', { token: next.refresh_token });
    for (const token of [next.access_token, next.refresh_token]) assert.equal((await inspect(token)).active, false);
    if (process.env.PERO_RP_PYTHON) {
      stage = 'tenant-template';
      const child = require('node:child_process').spawn(process.env.PERO_RP_PYTHON,
        [require('node:path').resolve(__dirname, '../../examples/tenant-app/accept_local.py')], {
          env: { PERO_CLIENT_ID: client_id, PERO_CLIENT_SECRET: process.env.RP_SECRET,
            PERO_ISSUER: base, PERO_REDIRECT_URI: redirect_uri, PERO_SCOPES: 'openid',
            REDIS_URL: process.env.PERO_TEST_REDIS_URL },
          stdio: ['pipe', 'pipe', 'ignore'], timeout: 60000,
        });
      const exited = require('node:events').once(child, 'exit');
      try {
        const lines = require('node:readline').createInterface({ input: child.stdout })[Symbol.asyncIterator]();
        stage = 'template-start';
        const {value: url} = await lines.next();
        assert.ok(url.startsWith(base + '/oauth2/authorize?'));
        stage = 'template-authorize';
        await page.goto(url);
        const screen = new URL(page.url()).pathname;
        stage = ["login","consent","callback","error","access"].find(name=>screen.endsWith("/"+name)) || "template-navigation";
        if (new URL(page.url()).pathname === '/sso/consent') {
          await page.getByRole('button', { name: /^(允许访问|确认并继续登录)$/ }).click();
        }
        await page.getByText('RP callback').waitFor();
        stage = 'template-callback';
        child.stdin.write(page.url() + '\n');
        const {value: stepUp} = await lines.next();
        assert.ok(stepUp.startsWith(base + '/oauth2/authorize?'));
        assert.equal(new URL(stepUp).searchParams.get('prompt'), 'mfa');
        stage = 'template-step-up';
        await page.goto(stepUp);
        const otp = page.locator('input[name=code][autocomplete=one-time-code]');
        await otp.waitFor();
        process.stdout.write('otp');
        const [value] = await require('node:events').once(process.stdin, 'data');
        process.stdin.pause();
        await otp.fill(value.toString());
        await page.getByRole('button', {name: '验证并继续'}).click();
        stage = 'template-step-up-callback';
        await page.getByText('RP callback').waitFor();
        child.stdin.end(page.url() + '\n');
        const [code] = await exited;
        stage = `template-finish-${code}`;
        assert.equal(code, 0);
      } finally {
        child.kill();
      }
    }
    stage = 'logout';
    assert.ok((await context.cookies()).some((c) => c.name === 'pero_sso'));
    const end = new URLSearchParams({ id_token_hint: first.id_token, post_logout_redirect_uri: `${rp}/out`, state });
    await page.goto(`${base}/oauth2/session/end?${end}`);
    if (new URL(page.url()).origin === base) {
      await page.getByRole('button', { name: '确认退出', exact: true }).click();
    }
    await page.getByText('Signed out').waitFor();
    assert.equal(page.url(), `${rp}/out?state=${state}`);
    assert.ok(!(await context.cookies()).some((c) => c.name === 'pero_sso'));
    await page.goto(`${base}/account/profile`);
    await page.waitForURL(`${base}/account/login?redirect=%2Faccount%2Fprofile`);
  } finally {
    await browser.close();
  }
})().catch(() => { console.log(stage); process.exitCode = 1; });
