import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import worker, {
    base64Decode, base64Encode, generateBase64Config, nodeToUri,
	importMasqueConfig, parseClashProxies, parseMasque, parseNode, parseYaml, processNodes, proxyToClashYaml
} from '../_worker.js';

function makeUri(overrides = {}, server = 'masque.example.com', name = 'MASQUE') {
    const params = new URLSearchParams({
        'private-key': 'client+key/==',
        'public-key': 'server+key/==',
        ip: '172.16.0.2/32',
        ...overrides
    });
    return 'masque://' + server + ':443?' + params + '#' + encodeURIComponent(name);
}

test('MASQUE links convert credentials and typed options to Mihomo YAML', () => {
    const uri = makeUri({
        ipv6: 'fd00::2/128', sni: 'tunnel.example.com',
        uri: 'https://tunnel.example.com/connect?account=example',
        network: 'quic', mtu: '1280', udp: '1', 'skip-cert-verify': 'false',
        'handshake-timeout': '30', 'congestion-controller': 'bbr', cwnd: '32',
        'bbr-profile': 'conservative', 'remote-dns-resolve': 'true',
        dns: 'tls://1.1.1.1,https://dns.example.com/dns-query',
        'ip-stack.mode': 'mips', 'ip-stack.congestion-controller': 'bbr3',
        'dialer-proxy': 'HK Relay'
    }, '[2001:db8::1]', '香港 MASQUE');
    const node = parseNode(uri);
    assert.ok(node);
    const yaml = 'proxies:\n' + proxyToClashYaml(node);
    assert.deepEqual(parseYaml(yaml).proxies[0], {
        name: '香港 MASQUE', type: 'masque', server: '2001:db8::1', port: 443,
        'private-key': 'client+key/==', 'public-key': 'server+key/==',
        ip: '172.16.0.2/32', ipv6: 'fd00::2/128', sni: 'tunnel.example.com',
        uri: 'https://tunnel.example.com/connect?account=example',
        network: 'quic', mtu: 1280, udp: true, 'skip-cert-verify': false,
        'handshake-timeout': 30, 'congestion-controller': 'bbr', cwnd: 32,
        'bbr-profile': 'conservative', 'remote-dns-resolve': true,
        dns: ['tls://1.1.1.1', 'https://dns.example.com/dns-query'],
        'ip-stack': { mode: 'mips', 'congestion-controller': 'bbr3' },
        'dialer-proxy': 'HK Relay'
    });
    const fromYaml = parseClashProxies(yaml)[0];
    assert.deepEqual(parseMasque(nodeToUri(fromYaml)), { ...fromYaml, rawUri: nodeToUri(fromYaml) });
    assert.deepEqual(parseYaml('proxies:\n' + proxyToClashYaml(fromYaml)), parseYaml(yaml));
});

test('MASQUE keeps omitted defaults, explicit false and zero, and supported modes', () => {
    const simple = parseMasque(makeUri());
    assert.ok(simple);
    const yaml = proxyToClashYaml(simple);
    for (const field of ['network:', 'mtu:', 'udp:', 'skip-cert-verify:', 'handshake-timeout:']) {
        assert.ok(!yaml.includes(field), field + ' must not be added by default');
    }
    const explicit = parseMasque(makeUri({ udp: 'false', 'handshake-timeout': '0', 'remote-dns-resolve': '0' }));
    const options = parseYaml('proxies:\n' + proxyToClashYaml(explicit)).proxies[0];
    assert.equal(options.udp, false);
    assert.equal(options['handshake-timeout'], 0);
    assert.equal(options['remote-dns-resolve'], false);
    assert.equal(parseMasque(makeUri(), true).skipCertVerify, true);
    assert.equal(parseMasque(makeUri({ network: 'h2' })).network, 'h2');
    assert.ok(parseMasque(makeUri({ ip: '', ipv6: 'fd00::2/128' })));
    assert.ok(parseMasque(makeUri({ ip: '', network: 'h3-l4proxy', udp: 'false' })));
});

test('MASQUE rejects incomplete credentials and invalid link options without throwing', () => {
    const invalid = [
        makeUri({ 'private-key': '' }), makeUri({ 'public-key': '' }), makeUri({ ip: '' }),
        makeUri({ network: 'ws' }), makeUri({ udp: 'maybe' }), makeUri({ mtu: '1280garbage' }),
        makeUri({ mtu: '0' }), makeUri({ 'handshake-timeout': '-1' }), makeUri({ cwnd: '9007199254740992' }),
        makeUri().replace(':443?', ':0?'), makeUri().replace(':443?', ':65536?'),
        makeUri().replace(':443?', '?'), makeUri().replace(':443?', ':443/unexpected?'),
        makeUri().replace('masque://', 'masque://user@'), 'masque://[invalid]:443', 'masque://'
    ];
    for (const uri of invalid) assert.equal(parseNode(uri), null);
});

test('MASQUE preserves Base64 plus signs, repeated DNS, encoded URI values and renamed nodes', () => {
    const uri = makeUri({ 'private-key': '+client+key/==+', 'public-key': '+server+key/==+' });
    const node = parseMasque(uri.replaceAll('%2B', '+'));
    assert.equal(node.privateKey, '+client+key/==+');
    assert.equal(node.publicKey, '+server+key/==+');
    const dnsUri = makeUri({ dns: 'tls://1.1.1.1' }).replace('#', '&dns=https%3A%2F%2Fdns.example.com%2Fdns-query#');
    assert.deepEqual(parseMasque(dnsUri).dns, ['tls://1.1.1.1', 'https://dns.example.com/dns-query']);
    node.name = '新名称';
    const exported = nodeToUri(node);
    assert.ok(exported.includes('%2B'));
    assert.equal(parseMasque(exported).name, '新名称');
    assert.equal(parseMasque(exported).privateKey, '+client+key/==+');
});

test('MASQUE deduplication retains distinct keys and tunnel settings on one server', () => {
    const uris = [
        makeUri(), makeUri({}, 'masque.example.com', 'same config'),
        makeUri({ 'private-key': 'other-client-key' }), makeUri({ 'public-key': 'other-server-key' }),
        makeUri({ ip: '172.16.0.3/32' }), makeUri({ network: 'h2' }), makeUri({ sni: 'other.example.com' })
    ];
    const nodes = processNodes(uris.map(uri => parseNode(uri)));
    assert.equal(nodes.length, 6);
    assert.equal(nodes[0].name, 'MASQUE');
    assert.equal(nodes[1].name, 'MASQUE 2');
});

test('MASQUE accepts inline Clash YAML with DNS and nested IP stack options', () => {
    const yaml = 'proxies:\n  - {name: Inline, type: masque, server: masque.example.com, port: 443, private-key: "client+key/==", public-key: "server+key/==", ip: "172.16.0.2/32", network: h2, udp: false, dns: [1.1.1.1, "tls://1.0.0.1"], ip-stack: {mode: mips, congestion-controller: bbr3}}';
    const nodes = parseClashProxies(yaml);
    assert.equal(nodes.length, 1);
    assert.deepEqual(nodes[0].dns, ['1.1.1.1', 'tls://1.0.0.1']);
    assert.equal(nodes[0].ipStackMode, 'mips');
    assert.equal(nodes[0].ipStackCongestionController, 'bbr3');
    assert.equal(nodes[0].udp, false);
    assert.equal(nodes[0].network, 'h2');
    assert.equal(parseMasque(nodeToUri(nodes[0])).publicKey, 'server+key/==');
});

test('Worker aggregates MASQUE links, remote text, Base64 and YAML into Clash groups', async (t) => {
    const direct = makeUri({}, 'direct.example.com', 'Direct MASQUE');
    const remoteText = makeUri({ network: 'h2' }, 'text.example.com', 'Remote text');
    const remoteB64 = makeUri({}, '[2001:db8::2]', 'Remote Base64');
    const remoteYaml = 'proxies:\n' + proxyToClashYaml(parseMasque(makeUri({}, 'yaml.example.com', 'Remote YAML')));
    const responses = new Map([
        ['https://subscriptions.example.com/text', remoteText],
        ['https://subscriptions.example.com/base64', base64Encode(remoteB64)],
        ['https://subscriptions.example.com/yaml', remoteYaml]
    ]);
    t.mock.method(globalThis, 'fetch', async (url) => {
        assert.ok(responses.has(String(url)), 'Unexpected network request: ' + url);
        return new Response(responses.get(String(url)));
    });
    const env = {
        TOKEN: 'masque-test-token', SUBCONFIG: '[custom]\nruleset=节点选择,[]FINAL', OVERRIDE: 'none',
        LINK: [direct, 'masque://invalid', ...responses.keys()].join('\n')
    };
    const response = await worker.fetch(new Request('https://worker.example.com/masque-test-token?clash'), env);
    assert.equal(response.status, 200);
    const config = parseYaml(await response.text());
    assert.equal(config.proxies.length, 4);
    assert.deepEqual(config.proxies.map(proxy => proxy.name), ['Direct MASQUE', 'Remote text', 'Remote Base64', 'Remote YAML']);
    assert.ok(config.proxies.every(proxy => proxy.type === 'masque' && proxy['private-key'] === 'client+key/=='));
    const names = config['proxy-groups'].find(group => group.name === '节点选择').proxies;
    for (const proxy of config.proxies) assert.ok(names.includes(proxy.name));
    const b64Response = await worker.fetch(new Request('https://worker.example.com/masque-test-token?b64'), env);
    assert.equal(base64Decode(await b64Response.text()), '');
});

test('MASQUE retains common outbound fields and three-level smux options in links and YAML', () => {
    const node = parseMasque(makeUri({
        'name-cert-verify': 'verify.example.com', 'ip-version': 'ipv6-prefer',
        'interface-name': 'Ethernet 2', 'routing-mark': '0', tfo: 'false', mptcp: 'true',
        'smux.enabled': 'true', 'smux.protocol': 'h2mux', 'smux.max-connections': '4',
        'smux.min-streams': '4', 'smux.max-streams': '0', 'smux.statistic': 'false',
        'smux.only-tcp': 'true', 'smux.padding': 'false', 'smux.brutal-opts.enabled': 'true',
        'smux.brutal-opts.up': '50', 'smux.brutal-opts.down': '100 Mbps'
    }));
    const yaml = 'proxies:\n' + proxyToClashYaml(node);
    const config = parseYaml(yaml).proxies[0];
    assert.equal(config['name-cert-verify'], 'verify.example.com');
    assert.equal(config['ip-version'], 'ipv6-prefer');
    assert.equal(config['interface-name'], 'Ethernet 2');
    assert.equal(config['routing-mark'], 0);
    assert.equal(config.tfo, false);
    assert.equal(config.mptcp, true);
    assert.deepEqual(config.smux, {
        enabled: true, protocol: 'h2mux', 'max-connections': 4, 'min-streams': 4,
        'max-streams': 0, statistic: false, 'only-tcp': true, padding: false,
        'brutal-opts': { enabled: true, up: 50, down: '100 Mbps' }
    });
    const fromYaml = parseClashProxies(yaml)[0];
    assert.equal(fromYaml.smuxBrutalUp, '50');
    assert.equal(fromYaml.smuxBrutalDown, '100 Mbps');
    assert.equal(fromYaml.routingMark, 0);
    assert.equal(nodeToUri(fromYaml), nodeToUri(node));

    const inline = 'proxies:\n- {name: Inline, type: masque, server: masque.example.com, port: 443, private-key: client, public-key: server, ip: 172.16.0.2, smux: {enabled: true, brutal-opts: {enabled: false, up: 50, down: 100}}}';
    const parsed = parseClashProxies(inline)[0];
    assert.equal(parsed.smuxBrutalEnabled, false);
    assert.equal(parsed.smuxBrutalDown, '100');
    const mixed = inline.replace(', smux: {', '\n  smux: {').replace(/}}}$/, '}}');
    const blockWithInline = mixed.replace('- {name: Inline, type: masque, server: masque.example.com, port: 443, private-key: client, public-key: server, ip: 172.16.0.2', '- name: Mixed\n  type: masque\n  server: masque.example.com\n  port: 443\n  private-key: client\n  public-key: server\n  ip: 172.16.0.2');
    assert.equal(parseClashProxies(blockWithInline)[0].smuxBrutalUp, '50');

    assert.equal(processNodes([node, parseMasque(makeUri({ tfo: 'true' }))]).length, 2);
    assert.equal(parseMasque(makeUri({ 'routing-mark': 'not-a-number' })), null);
    assert.equal(parseMasque(makeUri({ 'smux.enabled': 'maybe' })), null);
});

function makeUsqueConfig(overrides = {}) {
    return {
        private_key: 'client+key/==',
        endpoint_pub_key: '-----BEGIN PUBLIC KEY-----\nserver+\nkey/==\n-----END PUBLIC KEY-----\n',
        endpoint_v4: '192.0.2.1', endpoint_v6: '2001:db8::1',
        endpoint_h2_v4: '192.0.2.2', endpoint_h2_v6: '2001:db8::2',
        ipv4: '172.16.0.2', ipv6: 'fd00::2', id: 'not-used-in-mihomo',
        ...overrides
    };
}

test('usque JSON import produces separate QUIC/H2 endpoint links with normalized public keys', () => {
    const links = importMasqueConfig(JSON.stringify(makeUsqueConfig()), 'usque.json');
    assert.equal(links.length, 4);
    const nodes = links.map(link => parseMasque(link));
    assert.deepEqual(nodes.map(node => [node.server, node.network]), [
        ['192.0.2.1', 'quic'], ['2001:db8::1', 'quic'], ['192.0.2.2', 'h2'], ['2001:db8::2', 'h2']
    ]);
    assert.equal(nodes[0].name, 'usque QUIC IPv4');
    for (const node of nodes) {
        assert.equal(node.privateKey, 'client+key/==');
        assert.equal(node.publicKey, 'server+key/==');
        assert.equal(node.ip, '172.16.0.2');
        assert.equal(node.ipv6, 'fd00::2');
        assert.equal(node.port, 443);
        assert.equal(node.udp, true);
        assert.ok(!nodeToUri(node).includes('not-used-in-mihomo'));
    }
    assert.ok(links[1].startsWith('masque://[2001:db8::1]:443?'));
    const fewer = importMasqueConfig(JSON.stringify(makeUsqueConfig({ endpoint_v6: '', endpoint_h2_v4: '', endpoint_h2_v6: '' })));
    assert.equal(fewer.length, 1);
});

test('Clash YAML import extracts only MASQUE nodes and retains their nested settings', () => {
    const first = parseMasque(makeUri({ 'smux.brutal-opts.up': '50', 'smux.enabled': 'false' }, 'first.example.com', 'Imported'));
    const second = parseMasque(makeUri({ network: 'h2' }, 'second.example.com', 'Imported'));
    const yaml = '\uFEFFproxies:\n' + [
        proxyToClashYaml(first), proxyToClashYaml(first), proxyToClashYaml(second),
        proxyToClashYaml(parseNode('trojan://example@other.example.com:443#Other'))
    ].join('\n');
    const links = importMasqueConfig(yaml, 'nodes.yaml');
    assert.equal(links.length, 2);
    assert.equal(parseMasque(links[0]).smuxBrutalUp, '50');
    assert.equal(parseMasque(links[1]).name, 'Imported 2');
    const asJson = JSON.stringify({ proxies: [parseYaml('proxies:\n' + proxyToClashYaml(first)).proxies[0]] });
    assert.equal(importMasqueConfig(asJson).length, 1);
    assert.throws(() => importMasqueConfig('{invalid'), /JSON/);
    assert.throws(() => importMasqueConfig('{}'), /未找到有效 MASQUE/);
    assert.throws(() => importMasqueConfig('proxies:\n  - {name: Other, type: ss, server: other.example.com, port: 443}'), /未找到有效 MASQUE/);
    assert.throws(() => importMasqueConfig('a'.repeat(1024 * 1024 + 1)), /1 MiB/);
});

test('MASQUE import endpoint requires admin access and returns links without saving to KV', async () => {
    const writes = [];
    const env = { TOKEN: 'admin', GUESTTOKEN: 'guest', KV: { put: async (...args) => writes.push(args) } };
    const payload = JSON.stringify({ filename: 'config.json', content: JSON.stringify(makeUsqueConfig()) });
    const request = (token, body = payload) => new Request('https://worker.example.com/' + token + '?import=masque', { method: 'POST', body });
    const response = await worker.fetch(request('admin'), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
    assert.equal((await response.json()).links.length, 4);
    assert.deepEqual(writes, []);
    assert.equal((await worker.fetch(request('guest'), env)).status, 403);
    assert.equal((await worker.fetch(new Request('https://worker.example.com/admin?import=masque'), env)).status, 405);
    const invalid = await worker.fetch(request('admin', 'invalid'), env);
    assert.equal(invalid.status, 400);
    assert.match((await invalid.json()).error, /JSON/);
    const missing = await worker.fetch(request('admin', '{}'), env);
    assert.equal(missing.status, 400);
});

test('MASQUE appears only in Clash output while mixed Base64 subscriptions keep other node names', async () => {
    const trojan = 'trojan://example@other.example.com:443#Shared';
    const env = {
        TOKEN: 'formats', OVERRIDE: 'none', SUBCONFIG: '[custom]\nruleset=节点选择,[]FINAL',
        LINK: [makeUri({}, 'masque.example.com', 'Shared'), trojan].join('\n')
    };
    const fetchConfig = (query, ua) => worker.fetch(new Request('https://worker.example.com/formats' + query, { headers: { 'User-Agent': ua } }), env);
    for (const [query, ua] of [['?clash', ''], ['?meta', ''], ['?mihomo', ''], ['', 'Clash Meta']]) {
        const config = parseYaml(await (await fetchConfig(query, ua)).text());
        assert.deepEqual(config.proxies.map(node => node.type), ['masque', 'trojan']);
    }
    for (const [query, ua] of [['?b64', 'Clash Meta'], ['?base64', ''], ['', 'Loon']]) {
        assert.equal(base64Decode(await (await fetchConfig(query, ua)).text()), trojan);
    }
    assert.equal(base64Decode(generateBase64Config([parseMasque(makeUri()), parseNode(trojan)])), trojan);
});

test('Admin file import appends links, handles per-file errors and waits for explicit save', async () => {
    const writes = [];
    const env = {
        TOKEN: 'admin', OVERRIDE: 'none',
        KV: { get: async () => null, put: async (...args) => writes.push(args), delete: async () => {} }
    };
    const html = await (await worker.fetch(new Request('https://worker.example.com/admin', { headers: { 'User-Agent': 'Mozilla/5.0' } }), env)).text();
    assert.ok(html.includes('id="masqueFileInput"'));
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    new vm.Script(script);
    const functionSource = script.slice(script.indexOf('async function importMasqueFiles'), script.indexOf('function formatDeduplicate'));
    const elements = new Map([
        ['content', { value: 'trojan://example@other.example.com:443#Existing' }],
        ['masqueImportBtn', { disabled: false }], ['masqueImportStatus', { textContent: '' }]
    ]);
    let dirtyCount = 0;
    const context = vm.createContext({
        document: { getElementById: id => elements.get(id) },
        window: { location: { href: 'https://worker.example.com/admin' } },
        URL, markDirty: () => dirtyCount++, updateStats: () => {}, showToast: () => {},
        fetch: (url, options) => worker.fetch(new Request(url, options), env)
    });
    vm.runInContext(functionSource, context);
    const content = JSON.stringify(makeUsqueConfig({ endpoint_h2_v4: '', endpoint_h2_v6: '' }));
    const input = { value: 'selected', files: [
        { name: 'bad.json', size: 3, text: async () => '{no' },
        { name: 'config.json', size: content.length, text: async () => content }
    ] };
    await context.importMasqueFiles(input);
    assert.equal(elements.get('content').value.split('\n').length, 3);
    assert.equal(dirtyCount, 1);
    assert.deepEqual(writes, []);
    assert.equal(elements.get('masqueImportBtn').disabled, false);
    assert.equal(input.value, '');
    assert.match(elements.get('masqueImportStatus').textContent, /bad.json/);
    await context.importMasqueFiles(input);
    assert.equal(elements.get('content').value.split('\n').length, 3);
    assert.match(elements.get('masqueImportStatus').textContent, /跳过 2 个重复/);
});
