import test from 'node:test';
import assert from 'node:assert/strict';
import worker, {
    base64Encode, base64Decode, parseYaml, parseNode, nodeToUri, parseClashProxies,
    proxyToClashYaml, handleRuleProxyRequest, loadOverrideConfig, loadSubConfig
} from '../_worker.js';

const link = 'trojan://demo@hk.example.com:443#A';
const failure = () => new Response('', { status: 503 });
function subscribe(LINK, format = 'clash', options = {}) {
    return worker.fetch(new Request('https://worker.example.com/demo?' + format), {
        TOKEN: 'demo', LINK, OVERRIDE: 'none', SUBCONFIG: '[custom]\nruleset=DIRECT,[]FINAL', ...options
    });
}

test('Unavailable sources return 503 only when no usable nodes remain', async t => {
    t.mock.method(globalThis, 'fetch', failure);
    const url = 'https://down.example.com/sub';
    for (const format of ['clash', 'b64']) {
        const res = await subscribe(url, format);
        assert.equal(res.status, 503);
        assert.equal(res.headers.get('Cache-Control'), 'no-store');
    }
    const partial = await subscribe(url + '\n' + link, 'b64');
    assert.equal(partial.status, 200);
    assert.equal(partial.headers.get('X-Subscription-Fallback'), 'partial');
    assert.equal(base64Decode(await partial.text()), link);
});

test('Unpadded source fallback is scoped to the URL, expires and respects current settings', async t => {
    const url = 'https://retry.example.com/sub';
    const encoded = base64Encode(link).replace(/=+$/, '');
    assert.notEqual(encoded.length % 4, 0);
    const fetch = t.mock.method(globalThis, 'fetch', () => new Response(encoded));
    const first = await subscribe(url, 'b64');
    assert.equal(base64Decode(await first.text()), link);
    fetch.mock.mockImplementation(failure);
    const fallback = await subscribe(url, 'clash', { SCV: 'true' });
    assert.equal(fallback.headers.get('X-Subscription-Fallback'), 'stale');
    assert.equal(parseYaml(await fallback.text()).proxies[0]['skip-cert-verify'], true);
    assert.equal((await subscribe(url + '2')).status, 503);
    const now = Date.now();
    t.mock.method(Date, 'now', () => now + 31 * 60 * 1000);
    assert.equal((await subscribe(url)).status, 503);
});

test('HTML and error messages are skipped before caching rule, INI and override downloads', async t => {
    const calls = new Map();
    const root = 'https://raw.githubusercontent.com/example/test/main/';
    const bodies = { 'proxy.list': 'DOMAIN-SUFFIX,example.org', 'test.ini': 'ruleset=DIRECT,[]FINAL', 'dns.yaml': 'dns:\n  enable: true' };
    t.mock.method(globalThis, 'fetch', url => {
        const file = url.split('/').at(-1);
        const count = (calls.get(file) || 0) + 1;
        calls.set(file, count);
        return new Response(count === 1 ? '<html>Maintenance</html>' : count === 2 ? 'Bad gateway' : bodies[file]);
    });
    const rule = () => handleRuleProxyRequest(new Request('https://worker.example.com/demo/rule'), root + 'proxy.list');
    assert.equal((await (await rule()).text()).trim(), bodies['proxy.list']);
    assert.equal((await rule()).headers.get('X-Cache-Status'), 'HIT-MEMORY');
    assert.deepEqual((await loadSubConfig(root + 'test.ini')).directRules, ['MATCH,DIRECT']);
    assert.equal(await loadOverrideConfig(root + 'dns.yaml'), bodies['dns.yaml']);
    assert.deepEqual([...calls.values()], [3, 3, 3]);
});

test('INI priority survives interleaved providers and missing custom group references', async () => {
    const SUBCONFIG = [
        'ruleset=DIRECT,[]DOMAIN-SUFFIX,example.com',
        'ruleset=Proxy,https://example.org/global.list',
        'ruleset=REJECT,DOMAIN,ads.example.org',
        'ruleset=Other,https://example.org/extra.list',
        'custom_proxy_group=Proxy`select`[]Missing`.*',
        'custom_proxy_group=Proxy`select`[]DIRECT'
    ].join('\n');
    const cfg = parseYaml(await (await subscribe(link, 'clash', { SUBCONFIG })).text());
    assert.deepEqual(cfg.rules.slice(0, 4), [
        'DOMAIN-SUFFIX,example.com,DIRECT', 'RULE-SET,global,Proxy',
        'DOMAIN,ads.example.org,REJECT', 'RULE-SET,extra,Other'
    ]);
    assert.equal(cfg.rules.at(-1), 'MATCH,Proxy');
    assert.deepEqual(cfg['proxy-groups'].map(g => g.name), ['Proxy', 'Other']);
    assert.deepEqual(cfg['proxy-groups'][0].proxies, ['A']);
    assert.ok(cfg['proxy-groups'][1].proxies.includes('Proxy'));
});

test('Clash group collisions keep dialer references consistent without changing Base64 names', async () => {
    const input = [link, 'trojan://demo@sg.example.com:443#Proxy', 'dialer-proxy:// A,Proxy#Chained'].join('\n');
    const SUBCONFIG = 'custom_proxy_group=Proxy`select`.*\nruleset=Proxy,[]FINAL';
    const result = parseYaml(await (await subscribe(input, 'clash', { SUBCONFIG })).text());
    assert.deepEqual(result.proxies.map(n => n.name), ['A', 'Proxy 2', 'Chained']);
    assert.equal(result.proxies[2]['dialer-proxy'], 'Proxy 2');
    assert.equal(result.rules.at(-1), 'MATCH,Proxy');
    const raw = base64Decode(await (await subscribe(input, 'b64', { SUBCONFIG })).text());
    assert.equal(parseNode(raw.split('\n')[1]).name, 'Proxy');
});

test('Clash sources retain SSR, SS plugin, Hysteria2 hopping and VMess gRPC settings', async t => {
    const yaml = [
        'proxies:',
        '- {name: SSR, type: ssr, server: a.example.com, port: 443, password: demo, cipher: aes-128-cfb, protocol: auth_sha1_v4, protocol-param: param, obfs: tls1.2_ticket_auth, obfs-param: test.org}',
        '- {name: HY, type: hysteria2, server: b.example.com, port: 443, ports: 443-550, password: demo}',
        '- {name: VM, type: vmess, server: c.example.com, port: 443, uuid: sample, network: grpc, grpc-opts: {grpc-service-name: demoSvc}}',
        '- {name: SS, type: ss, server: d.example.com, port: 443, password: demo, cipher: aes-128-gcm, plugin: obfs, plugin-opts: {mode: tls, host: example.com}}'
    ].join('\n');
    t.mock.method(globalThis, 'fetch', () => new Response(yaml));
    const url = 'https://convert.example.org/sub';
    const clash = await (await subscribe(url)).text();
    assert.ok(!clash.includes('undefined'));
    const base64 = await (await subscribe(url, 'b64')).text();
    const nodes = base64Decode(base64).split('\n').map(uri => parseNode(uri));
    for (const [ssr, hy, vm, ss] of [nodes, parseClashProxies(clash)]) {
        assert.equal(ssr.protocol, 'auth_sha1_v4');
        assert.equal(ssr.obfsParam, 'test.org');
        assert.equal(ssr.protocolParam, 'param');
        assert.equal(ssr.cipher, 'aes-128-cfb');
        assert.equal(hy.ports, '443-550');
        assert.equal(vm.grpcOpts.serviceName, 'demoSvc');
        assert.equal(ss.plugin, 'obfs');
        assert.deepEqual(ss.pluginOpts, { mode: 'tls', host: 'example.com' });
    }
});

test('Base64 applies SCV and unique names without dropping client-specific options', async () => {
    const vm = 'vmess://' + base64Encode(JSON.stringify({ ps: 'A', add: 'vm.example.com', port: '443', id: 'test', extra: 42 }));
    const input = [link, 'trojan://demo@two.example:443?extra=a%2Bb#A', vm, 'hy2://demo@hy.example:443#A', 'tuic://id:demo@tuic.example:443#A'];
    const res = await subscribe(input.join('\n'), 'b64', {SCV: 'true'});
    const links = base64Decode(await res.text()).split('\n');
    const nodes = links.map(uri => parseNode(uri));
    assert.deepEqual(nodes.map(n => n.name), ['A', 'A 2', 'A 3', 'A 4', 'A 5']);
    assert.ok(nodes.every(n => n.skipCertVerify));
    assert.equal(new URL(links[1]).searchParams.get('extra'), 'a+b');
    assert.equal(JSON.parse(base64Decode(links[2].slice(8))).extra, 42);
});

test('URI credentials and WS paths decode once; SIP002 plugin query accepts a slash', () => {
    for (const type of ['trojan', 'hysteria2', 'tuic']) {
        const input = {type, server: 'x.example', port: 443, uuid: 'test', password: ['a','@','b:#%40'].join(''), name: 'node'};
        const node = parseNode(nodeToUri(input));
        assert.equal(node.server, input.server);
        assert.equal(node.password, input.password);
    }
    for (const type of ['vless', 'trojan']) {
        assert.equal(parseNode(type + '://demo@host.example:443?type=ws&path=%2Fws%252Fabc').wsOpts.path, '/ws%2Fabc');
    }
    const ss = parseNode('ss://' + base64Encode('aes-128-gcm:demo') + '@a.example:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.com');
    assert.equal(ss.pluginOpts.mode, 'tls');
    assert.match(proxyToClashYaml(ss), /plugin: obfs/);
});
