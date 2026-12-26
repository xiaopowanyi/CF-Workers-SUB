import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import worker, { base64Decode, deepMerge, parseYaml, parseMasque, proxyToClashYaml, processNodes, parseNode, generateClashConfig, applyYamlOverride, parseClashProxies, loadSubConfig, loadOverrideConfig, handleRuleProxyRequest } from '../_worker.js';

function environment(entries = [], put) {
    const store = new Map(entries);
    const writes = [];
    return {
        store, writes,
        env: {
            TOKEN: 'admin', GUESTTOKEN: 'guest', SUBCONFIG: '[custom]\nruleset=Final,[]FINAL', OVERRIDE: 'none',
            KV: {
                get: async key => store.get(key) ?? null,
                put: async (key, value) => {
                    writes.push([key, value]);
                    if (put) await put(key, value);
                    store.set(key, value);
                },
                delete: async key => store.delete(key)
            }
        }
    };
}

function request(path = '/admin', init = {}) {
    return new Request('https://worker.example.com' + path, {
        ...init, headers: { 'User-Agent': 'Mozilla/5.0', ...init.headers }
    });
}

test('An explicitly empty node list survives migration and produces an empty subscription', async () => {
    const { env, writes } = environment([['LINK.txt', ''], ['/LINK.txt', 'trojan://old@old.example.com:443#Old']]);
    const originalFetch = globalThis.fetch;
    const requests = [];
    globalThis.fetch = async url => { requests.push(String(url)); return new Response('trojan://default@fallback.example.com:443#Default'); };
    try {
        const response = await worker.fetch(request('/admin?b64'), env);
        assert.equal(base64Decode(await response.text()), '');
        assert.deepEqual(requests, []);
        assert.deepEqual(writes, []);
    } finally { globalThis.fetch = originalFetch; }
});

test('Malformed JSON and non-string configuration values are rejected before any KV writes', async () => {
    for (const body of ['{invalid', JSON.stringify({ link: 'replacement', subConfig: 42 }), 'null', '[]']) {
        const { env, writes, store } = environment([['LINK.txt', 'original']]);
        const response = await worker.fetch(request('/admin', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body
        }), env);
        assert.equal(response.status, 400, body);
        assert.equal(store.get('LINK.txt'), 'original');
        assert.deepEqual(writes, []);
    }
});

test('A KV save failure returns an error without writing the JSON envelope as node data', async () => {
    const { env, writes, store } = environment([['LINK.txt', 'original'], ['CONFIG.txt', 'old.ini']], async () => {
        throw new Error('Storage unavailable');
    });
    const body = JSON.stringify({ link: 'replacement', subConfig: 'https://example.com/rules.ini' });
    const response = await worker.fetch(request('/admin', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body
    }), env);
    assert.equal(response.status, 500);
    assert.equal(writes.length, 1);
    assert.equal(store.get('LINK.txt'), 'original');
    assert.equal(store.get('CONFIG.txt'), 'old.ini');
    assert.equal(store.has('settings.v1.json'), false);
});

test('Plain text node saves remain supported and guest writes are forbidden', async () => {
    const { env, store } = environment();
    const body = 'trojan://example@server.example.com:443#Node';
    assert.equal((await worker.fetch(request('/admin', { method: 'POST', body }), env)).status, 200);
    assert.equal(JSON.parse(store.get('settings.v1.json')).link, body);
    assert.equal((await worker.fetch(request('/guest', { method: 'POST', body: 'changed' }), env)).status, 403);
    assert.equal(JSON.parse(store.get('settings.v1.json')).link, body);
});

test('A single snapshot migrates legacy fields and preserves multiline settings on partial saves', async () => {
    const ini = '[custom]\nruleset=DIRECT,[]FINAL';
    const yaml = 'dns:\n  enable: false';
    const { env, writes, store } = environment([['/LINK.txt', 'trojan://demo@a.example:443#A'], ['CONFIG.txt', ini], ['OVERRIDE.txt', yaml]]);
    const page = await (await worker.fetch(request(), env)).text();
    for (const text of [ini, yaml]) assert.ok(page.includes(text + '</textarea>'));
    assert.equal(writes.length, 0);
    const save = body => worker.fetch(request('/admin?override=none', { method: 'POST', body }), env);
    assert.equal((await save(JSON.stringify({ghProxy: 'direct'}))).status, 200);
    assert.equal(writes.length, 1);
    assert.deepEqual(JSON.parse(store.get('settings.v1.json')), {
        link: store.get('/LINK.txt'), subConfig: ini, override: yaml, ghProxy: 'direct'
    });
    assert.equal((await save('trojan://demo@b.example:443#B')).status, 200);
    const config = parseYaml(await (await worker.fetch(request('/admin?clash'), env)).text());
    assert.equal(config.proxies[0].name, 'B');
    assert.equal(config.dns.enable, false);
    assert.equal(config.rules.at(-1), 'MATCH,DIRECT');
    assert.equal((await save('')).status, 200);
    assert.equal(await (await worker.fetch(request('/admin?b64'), env)).text(), '');
});

test('Dashboard escapes stored markup, quoted attributes and embedded script delimiters', async () => {
    const content = '</textarea><div data-regression="unexpected">& nodes';
    const ghProxy = '</script><div data-regression="script">';
    const { env } = environment([
        ['LINK.txt', content], ['GHPROXY.txt', ghProxy],
        ['CONFIG.txt', 'https://example.com/" data-regression="attribute'], ['OVERRIDE.txt', 'none']
    ]);
    env.SUBNAME = '<My & "Subscriptions">';
    const response = await worker.fetch(request(), env);
    const html = await response.text();
    assert.ok(!html.includes(content));
    assert.ok(!html.includes(ghProxy));
    assert.ok(html.includes('&lt;/textarea&gt;&lt;div'));
    assert.ok(html.includes('&lt;My &amp; &quot;Subscriptions&quot;&gt;'));
	const serializedCurrent = html.match(/const current = (.*);/)[1];
	assert.equal(vm.runInNewContext(serializedCurrent), ghProxy);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
    assert.equal(response.headers.get('Referrer-Policy'), 'no-referrer');
    for (const match of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new vm.Script(match[1]);
});

test('Deep merge uses only own configuration keys and ignores object prototype keys', () => {
	try {
    const target = {};
    const source = JSON.parse('{"__proto__":{"regressionPolluted":true},"__proto__!":{"unexpected":true},"dns":{"enable":true}}');
    deepMerge(target, source);
    assert.equal(Object.getPrototypeOf(target), Object.prototype);
    assert.equal(Object.prototype.regressionPolluted, undefined);
    assert.deepEqual(target.dns, { enable: true });
    const parsed = parseYaml('__proto__:\n  inheritedSetting: true\ndns:\n  enable: true');
    assert.equal(Object.getPrototypeOf(parsed), Object.prototype);
    const inherited = Object.create({ ignoredSetting: true });
    inherited.dns = { enable: false };
    assert.deepEqual(deepMerge({}, inherited), { dns: { enable: false } });
	} finally { delete Object.prototype.regressionPolluted; }
});

test('MASQUE rejects invalid tunnel addresses and H3 L4 UDP combinations', () => {
    const make = values => 'masque://server.example.com:443?' + new URLSearchParams({
        'private-key': 'client', 'public-key': 'server', ip: '172.16.0.2/32', ...values
    });
    for (const values of [{ ip: 'not-an-ip' }, { ip: '256.1.1.1/32' }, { ip: '172.16.0.2/33' }, { ipv6: 'invalid' }, { ipv6: 'fd00::2/129' }, { network: 'h3-l4proxy', udp: 'true' }]) {
        assert.equal(parseMasque(make(values)), null, JSON.stringify(values));
    }
    assert.ok(parseMasque(make({ ip: '172.16.0.2', ipv6: 'fd00::2' })));
});

test('Quoted MASQUE node names survive generated YAML round trips', () => {
    const name = 'Node "quoted" \\ path';
    const node = parseMasque('masque://server.example.com:443?' + new URLSearchParams({
        'private-key': 'client', 'public-key': 'server', ip: '172.16.0.2/32'
    }) + '#' + encodeURIComponent(name));
    const parsed = parseYaml('proxies:\n' + proxyToClashYaml(node));
    assert.equal(parsed.proxies[0].name, name);
    const trojan = parseNode('trojan://password@server.example.com:443#' + encodeURIComponent(name));
    assert.equal(parseClashProxies('proxies:\n' + proxyToClashYaml(trojan))[0].name, name);
});

test('Node deduplication retains different transports while ignoring names and property ordering', () => {
    const base = 'vless://uuid@server.example.com:443?security=tls&type=ws&';
    const first = parseNode(base + 'path=%2Ffirst&sni=first.example.com#First');
    const second = parseNode(base + 'path=%2Fsecond&sni=second.example.com#Second');
    const duplicate = parseNode(base + 'sni=first.example.com&path=%2Ffirst#Renamed');
    assert.equal(processNodes([first, second, duplicate]).length, 2);
});

test('Automatically renamed nodes do not collide with existing numbered names', () => {
    const nodes = ['Name', 'Name', 'Name 2'].map((name, index) => ({
        type: 'trojan', name, server: 'server' + index + '.example.com', port: 443, password: 'password'
    }));
    const processed = processNodes(nodes);
    assert.equal(new Set(processed.map(node => node.name)).size, 3);
});

test('Generated control API binds to loopback and remains configurable through explicit overrides', () => {
    const yaml = generateClashConfig([]);
    assert.equal(parseYaml(yaml)['external-controller'], '127.0.0.1:9090');
    assert.equal(parseYaml(applyYamlOverride(yaml, 'external-controller: 192.0.2.1:9090\nsecret: explicit-secret'))['external-controller'], '192.0.2.1:9090');
});

test('Subscription links preserve origin ports and credentials with reserved path characters', async () => {
    const { env } = environment([['LINK.txt', '']]);
    env.TOKEN = 'admin\'"/+?=token';
    const pageRequest = new Request('http://localhost:8788/' + encodeURIComponent(env.TOKEN), { headers: { 'User-Agent': 'Mozilla/5.0' } });
    const page = await worker.fetch(pageRequest, env);
    const html = await page.text();
    assert.ok(html.includes('http://localhost:8788/'));
    assert.ok(!html.includes("onclick=\"copyText('"));
    assert.equal(page.headers.get('Content-Type'), 'text/html;charset=utf-8');
	const decodeAttribute = value => value.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
	let handlers = 0;
	for (const [, attribute] of html.matchAll(/onclick="([^"]+)"/g)) {
		const code = decodeAttribute(attribute);
		if (!/^(?:copyText|showQr)\(/.test(code)) continue;
		const checkLink = value => {
			const link = new URL(value);
			assert.equal(link.origin, new URL(pageRequest.url).origin);
			assert.ok([new URL(pageRequest.url).pathname, '/guest'].includes(link.pathname));
		};
		vm.runInNewContext(code, {
			copyText: checkLink,
			showQr: (title, url) => checkLink(url)
		});
		handlers++;
	}
	assert.equal(handlers, 12);
    const subscription = await worker.fetch(new Request(pageRequest.url + '?b64'), env);
    assert.equal(subscription.headers.get('Cache-Control'), 'no-store');
    assert.equal(base64Decode(await subscription.text()), '');
});

test('Missing admin credentials keep management, import and node data inaccessible', async () => {
    const { env, store } = environment([['LINK.txt', 'private-node-marker']]);
    delete env.TOKEN;
    delete env.GUESTTOKEN;
    for (const path of ['/auto', '/sub', '/?import=masque']) {
        const response = await worker.fetch(request(path, { method: 'POST', body: 'replacement' }), env);
        assert.ok(!(await response.text()).includes('private-node-marker'));
        assert.equal(store.get('LINK.txt'), 'private-node-marker');
    }
});

test('Global certificate policy also applies to proxies imported from remote Clash YAML', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response('proxies:\n  - name: Remote\n    type: trojan\n    server: server.example.com\n    port: 443\n    password: password\n    skip-cert-verify: false\n');
    try {
        const env = { TOKEN: 'admin', GUESTTOKEN: 'guest', SCV: 'true', LINK: 'https://remote.example.com/sub', SUBCONFIG: '[custom]\nruleset=Final,[]FINAL', OVERRIDE: 'none' };
        const response = await worker.fetch(request('/admin?clash'), env);
        const nodes = parseClashProxies(await response.text());
        assert.equal(nodes[0].skipCertVerify, true);
    } finally { globalThis.fetch = originalFetch; }
});

test('Remote config and rule timeouts also cover slow response bodies', async () => {
    const originalFetch = globalThis.fetch;
    const originalSetTimeout = globalThis.setTimeout;
    let aborted = 0;
    globalThis.setTimeout = (callback, timeout, ...args) => originalSetTimeout(callback, Math.min(timeout, 10), ...args);
    globalThis.fetch = async (url, { signal }) => ({
        ok: true,
        text: () => new Promise((resolve, reject) => {
            const slowBody = originalSetTimeout(() => resolve('ruleset=Final,[]FINAL'), 60);
            signal.addEventListener('abort', () => {
                aborted++;
                clearTimeout(slowBody);
                reject(new Error('Response body timed out'));
            }, { once: true });
        })
    });
    try {
        assert.equal(await loadSubConfig('https://slowbody.example.com/rules.ini'), null);
        assert.equal(await loadOverrideConfig('https://slowbody.example.com/override.yaml'), null);
        const response = await handleRuleProxyRequest(request('/admin/rule'), 'https://slowbody.example.com/rules.list');
        assert.equal(response.status, 502);
        assert.equal(aborted, 3);
    } finally {
        globalThis.fetch = originalFetch;
        globalThis.setTimeout = originalSetTimeout;
    }
});
