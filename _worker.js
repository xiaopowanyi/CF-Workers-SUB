/**
 * 自建汇聚订阅 CF-Workers-SUB
 * 原生内置转换引擎（无需外部后端转换服务，安全不泄露节点，无转换超时）
 * 支持 Clash (Mihomo) 与 Base64 订阅生成
 * 节点信息严格按照填写的节点配置生成，不强制添加默认值，由客户端自行处理默认策略
 * 支持通过 环境变量 (SUBCONFIG) 或 前端页面选择/填写保存自定义 .ini 规则配置链接
 */

// 默认配置常量
const DEFAULT_FILENAME = 'CF-Workers-SUB';
const DEFAULT_SUB_UPDATE_TIME = 6;
const DEFAULT_TOTAL = 99; // TB
const DEFAULT_TIMESTAMP = 4102329600000; // 2099-12-31
const DIALER_PROXY_PREFIX = 'dialer-proxy://';
const CFIP_PREFIX = 'cfip://';

// 本项目的 MASQUE 输入链接使用与 Mihomo 对应的参数名；点号表示嵌套字段。
const MASQUE_FIELDS = [
	['private-key', 'privateKey', 'string'],
	['public-key', 'publicKey', 'string'],
	['ip', 'ip', 'string'],
	['ipv6', 'ipv6', 'string'],
	['uri', 'uri', 'string'],
	['sni', 'sni', 'string'],
	['network', 'network', 'string'],
	['mtu', 'mtu', 'integer'],
	['udp', 'udp', 'boolean'],
	['handshake-timeout', 'handshakeTimeout', 'integer'],
	['skip-cert-verify', 'skipCertVerify', 'boolean'],
	['name-cert-verify', 'nameCertVerify', 'string'],
	['congestion-controller', 'congestionController', 'string'],
	['cwnd', 'cwnd', 'integer'],
	['bbr-profile', 'bbrProfile', 'string'],
	['remote-dns-resolve', 'remoteDnsResolve', 'boolean'],
	['dns', 'dns', 'list'],
	['ip-stack.mode', 'ipStackMode', 'string'],
	['ip-stack.congestion-controller', 'ipStackCongestionController', 'string'],
	['dialer-proxy', 'dialerProxy', 'string'],
	['ip-version', 'ipVersion', 'string'],
	['interface-name', 'interfaceName', 'string'],
	['routing-mark', 'routingMark', 'integer'],
	['tfo', 'tfo', 'boolean'],
	['mptcp', 'mptcp', 'boolean'],
	['smux.enabled', 'smuxEnabled', 'boolean'],
	['smux.protocol', 'smuxProtocol', 'string'],
	['smux.max-connections', 'smuxMaxConnections', 'integer'],
	['smux.min-streams', 'smuxMinStreams', 'integer'],
	['smux.max-streams', 'smuxMaxStreams', 'integer'],
	['smux.statistic', 'smuxStatistic', 'boolean'],
	['smux.only-tcp', 'smuxOnlyTcp', 'boolean'],
	['smux.padding', 'smuxPadding', 'boolean'],
	['smux.brutal-opts.enabled', 'smuxBrutalEnabled', 'boolean'],
	['smux.brutal-opts.up', 'smuxBrutalUp', 'bandwidth'],
	['smux.brutal-opts.down', 'smuxBrutalDown', 'bandwidth']
];
const MAX_MASQUE_IMPORT_BYTES = 1024 * 1024;

// 默认自建节点与订阅链接常量
const DEFAULT_MAIN_DATA = `
https://cfxr.eu.org/getSub
`;

// 默认订阅规则配置文件常量
const DEFAULT_SUBCONFIG = "https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/my.ini";

// 默认 Clash 覆写配置文件常量
const DEFAULT_OVERRIDE = "https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/override.yaml";

// 缓存容器与容量上限保护机制 (LRU/FIFO 淘汰，防止内存溢出 OOM)
const MAX_CACHE_ENTRIES = 150;
const subConfigCache = new Map();
const overrideConfigCache = new Map();
const ruleMemoryCache = new Map();
// 仅在当前 Worker 实例短暂保留已解析成功的来源；不写入 KV 或公共缓存。
const subscriptionCache = new Map();
const SUB_FALLBACK_MS = 30 * 60 * 1000;

function setCacheWithLimit(map, key, value, maxItems = MAX_CACHE_ENTRIES) {
	if (map.size >= maxItems) {
		const oldestKey = map.keys().next().value;
		if (oldestKey !== undefined) {
			map.delete(oldestKey);
		}
	}
	map.set(key, value);
}

export default {
	async fetch(request, env) {
		const userAgentHeader = request.headers.get('User-Agent') || '';
		const userAgent = userAgentHeader.toLowerCase();
		const url = new URL(request.url);
		const token = url.searchParams.get('token');

		const mytoken = env.TOKEN || '';
		const BotToken = env.TGTOKEN || '';
		const ChatID = env.TGID || '';
		const TG = env.TG || 0;
		const subConfig = env.SUBCONFIG || DEFAULT_SUBCONFIG;
		const FileName = env.SUBNAME || DEFAULT_FILENAME;
		const SUBUpdateTime = env.SUBUPTIME || DEFAULT_SUB_UPDATE_TIME;
		const envScv = env.SCV === 'true';

		const currentDate = new Date();
		currentDate.setHours(0, 0, 0, 0);
		const timeTemp = Math.ceil(currentDate.getTime() / 1000);
		const fakeToken = mytoken ? await MD5MD5(`${mytoken}${timeTemp}`) : '';
		let guestToken = env.GUESTTOKEN || env.GUEST || '';
		if (!guestToken && mytoken) guestToken = await MD5MD5(mytoken);
		const 访客订阅 = guestToken;

		// 路径解析与鉴权检查
		const pathSegments = url.pathname.split('/').filter(Boolean);
		const isRuleReq = pathSegments.includes('rule');

		let reqToken = token;
		if (!reqToken && pathSegments.length > 0) {
			if (pathSegments[0] !== 'sub' && pathSegments[0] !== 'rule') {
				reqToken = safeDecodeURIComponent(pathSegments[0]);
			}
		}

		const adminTokens = [mytoken, fakeToken].filter(Boolean);
		const guestTokens = [访客订阅].filter(Boolean);
		const isAdminAuthorized = adminTokens.includes(token) ||
			adminTokens.includes(reqToken) ||
			(Boolean(mytoken) && (url.pathname === ("/" + mytoken) || url.pathname.includes("/" + mytoken + "?")));
		const isAuthorized = isAdminAuthorized ||
			guestTokens.includes(token) ||
			guestTokens.includes(reqToken);

		if (!isAuthorized) {
			if (TG == 1 && url.pathname !== "/" && url.pathname !== "/favicon.ico") {
				await sendMessage(`#异常访问 ${FileName}`, request.headers.get('CF-Connecting-IP'), `UA: ${userAgent}\n域名: ${url.hostname}\n入口: ${url.pathname + url.search}`, BotToken, ChatID);
			}
			if (env.URL302) return Response.redirect(env.URL302, 302);
			else if (env.URL) return await proxyURL(env.URL, url);
			else return new Response(await nginx(), {
				status: 200,
				headers: { 'Content-Type': 'text/html; charset=UTF-8' }
			});
		}

		if (url.searchParams.get('import') === 'masque') {
			if (!isAdminAuthorized) return new Response('Forbidden', { status: 403 });
			return handleMasqueImportRequest(request);
		}

		// 处理规则集中继请求 (/rule 或 /*/rule)
		if (isRuleReq) {
			const targetUrl = url.searchParams.get('url');
			if (!targetUrl) {
				return new Response('缺少 url 参数', { status: 400 });
			}
			return await handleRuleProxyRequest(request, targetUrl, env);
		}

		if (url.searchParams.has('flush') || url.searchParams.has('refresh') || url.searchParams.has('nocache')) {
			subConfigCache.clear();
			overrideConfigCache.clear();
		}

		if (request.method === 'POST' && !isAdminAuthorized) return new Response('Forbidden', { status: 403 });
		let saved = {};
		if (env.KV) {
			try { saved = await readSettings(env.KV); }
			catch { return new Response('读取配置失败，请稍后重试', { status: 503, headers: { 'Cache-Control': 'no-store' } }); }
			if (request.method === 'POST') return saveSettings(request, env.KV, saved);
		}
		// 临时参数只影响本次输出，不能写回持久配置。空覆写表示明确禁用。
		const currentSubConfig = url.searchParams.get('config') || saved.subConfig || subConfig;
		const currentGhProxy = url.searchParams.get('ghproxy') || saved.ghProxy || env.GH_PROXY || env.GHPROXY || 'worker';
		const currentOverride = url.searchParams.get('override') ?? url.searchParams.get('ov') ?? saved.override ?? env.OVERRIDE ?? DEFAULT_OVERRIDE;

		// 独立的局部 MainData 变量，彻底防止并发复用时内存泄漏和状态累加
		let currentMainData = DEFAULT_MAIN_DATA;

		// KV 管理页面与数据加载
		if (env.KV) {
			if (isAdminAuthorized && userAgent.includes('mozilla') && !url.search && url.pathname !== '/sub') {
				await sendMessage(`#编辑订阅 ${FileName}`, request.headers.get('CF-Connecting-IP'), `UA: ${userAgentHeader}\n域名: ${url.hostname}\n入口: ${url.pathname + url.search}`, BotToken, ChatID);
				return renderKVPage(request, env, saved.link ?? '', 访客订阅, currentSubConfig, currentGhProxy, currentOverride, mytoken, FileName);
			} else {
				currentMainData = saved.link ?? currentMainData;
			}
		} else {
			currentMainData = env.LINK || currentMainData;
			if (env.LINKSUB) {
				const subs = await parseTextLines(env.LINKSUB);
				currentMainData = currentMainData + '\n' + subs.join('\n');
			}
		}

		// 记录访问日志
		await sendMessage(`#获取订阅 ${FileName}`, request.headers.get('CF-Connecting-IP'), `UA: ${userAgentHeader}\n域名: ${url.hostname}\n入口: ${url.pathname + url.search}`, BotToken, ChatID);

		// 收集自建节点与远程订阅链接
		const allLines = await parseTextLines(currentMainData);
		const directNodes = [];
		const remoteSubUrls = [];
		const dialerProxyDirectives = [];
		const cfipDirectives = [];

		for (const line of allLines) {
			const lowerLine = line.toLowerCase();
			if (lowerLine.startsWith(CFIP_PREFIX)) {
				cfipDirectives.push(line);
			} else if (lowerLine.startsWith(DIALER_PROXY_PREFIX)) {
				dialerProxyDirectives.push(line);
			} else if (lowerLine.startsWith('http://') || lowerLine.startsWith('https://')) {
				remoteSubUrls.push(line);
			} else {
				directNodes.push(line);
			}
		}

		// 拉取远程订阅
		const sources = await fetchSubscriptions([...new Set(remoteSubUrls)], envScv);
		const parsedDirectNodes = directNodes.map(line => parseNode(line, envScv)).filter(Boolean);
		const clashParsedProxies = [];
		for (const source of sources) {
			const target = source.yaml ? clashParsedProxies : parsedDirectNodes;
			for (const node of source.nodes) target.push(node);
		}

		// 判断请求格式：只支持 clash 与 base64
		let outputFormat = 'base64';
		if (url.searchParams.has('clash') || url.searchParams.has('meta') || url.searchParams.has('mihomo')) {
			outputFormat = 'clash';
		} else if (url.searchParams.has('b64') || url.searchParams.has('base64')) {
			outputFormat = 'base64';
		} else if (userAgent.includes('clash') || userAgent.includes('meta') || userAgent.includes('mihomo') || userAgent.includes('stash')) {
			outputFormat = 'clash';
		}

		// MASQUE 仅用于 Clash / Mihomo；先过滤再去重，避免改变其他订阅的节点名称。
		const mergedNodes = [...parsedDirectNodes, ...clashParsedProxies];
		if (envScv) {
			for (const node of mergedNodes) {
				if (node.type === 'ss' || node.type === 'ssr') continue;
				node.skipCertVerify = true;
				if (outputFormat === 'base64') updateOriginalLink(node, false, true);
			}
		}
		const allNodes = processNodes(outputFormat === 'clash' ? mergedNodes : mergedNodes.filter(node => node.type !== 'masque'));
		if (!allNodes.length && sources.some(source => !source.nodes.length)) {
			return new Response('远程订阅暂不可用，请保留原配置并稍后重试。', {
				status: 503, headers: { 'Cache-Control': 'no-store', 'Retry-After': '300' }
			});
		}

		// 应用 Cloudflare 优选 IP 扩展指令（同时作用于 Clash / Mihomo 与 Base64 / Loon 订阅）
		applyCfipDirectives(allNodes, cfipDirectives);

		// dialer-proxy 指令只作用于 Clash / Mihomo 配置；Base64 订阅保持原有行为。
		if (outputFormat === 'clash') {
			applyDialerProxyDirectives(allNodes, dialerProxyDirectives);
		}

		// 构建响应头
		const responseHeaders = {
			"Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff",
			"Profile-Update-Interval": `${SUBUpdateTime}`,
			"Profile-web-page-url": request.url.split('?')[0]
		};

		if (sources.some(source => source.stale)) responseHeaders['X-Subscription-Fallback'] = 'stale';
		else if (sources.some(source => !source.nodes.length)) responseHeaders['X-Subscription-Fallback'] = 'partial';
		if (!userAgent.includes('mozilla')) {
			responseHeaders["Content-Disposition"] = `attachment; filename*=utf-8''${encodeURIComponent(FileName)}`;
		}

		if (outputFormat === 'clash') {
			responseHeaders["Content-Type"] = "text/yaml; charset=utf-8";
			// 确定有效的订阅 Token 用于构建规则中继基础 URL
			const effectiveToken = (token && [mytoken, fakeToken, 访客订阅].includes(token))
				? token
				: (reqToken && [mytoken, fakeToken, 访客订阅].includes(reqToken) ? reqToken : mytoken);
			const origin = (url.origin && url.origin !== 'null') ? url.origin : `https://${url.host}`;
			const isFlush = url.searchParams.has('flush') || url.searchParams.has('refresh') || url.searchParams.has('nocache');
			const workerRuleBase = isFlush
				? `${origin}/${encodeURIComponent(effectiveToken)}/rule?flush=1`
				: `${origin}/${encodeURIComponent(effectiveToken)}/rule`;

			// 根据当前选择或配置的 SUBCONFIG 解析规则与分组
			const subConfigParsed = await loadSubConfig(currentSubConfig, currentGhProxy);
			let clashYaml = generateClashConfig(allNodes, FileName, subConfigParsed, currentGhProxy, workerRuleBase);

			// 应用 Clash YAML 覆写配置 (OVERRIDE)
			const shouldApplyOverride = currentOverride &&
				currentOverride.trim() &&
				currentOverride.trim().toLowerCase() !== 'none' &&
				currentOverride.trim().toLowerCase() !== 'off' &&
				currentOverride.trim().toLowerCase() !== 'false';
			if (shouldApplyOverride) {
				try {
					const overrideYaml = await loadOverrideConfig(currentOverride, currentGhProxy);
					if (overrideYaml) {
						clashYaml = applyYamlOverride(clashYaml, overrideYaml);
					}
				} catch (err) {
					console.error('Failed to apply YAML override:', err);
				}
			}

			return new Response(clashYaml, { headers: responseHeaders });
		} else {
			responseHeaders["Content-Type"] = "text/plain; charset=utf-8";
			const base64Content = generateBase64Config(allNodes);
			return new Response(base64Content, { headers: responseHeaders });
		}
	}
};

// ==========================================
// 1. Base64 与 UTF-8 编解码
// ==========================================

export function base64Encode(str) {
	if (!str) return '';
	const bytes = new TextEncoder().encode(str);
	const binString = Array.from(bytes, (byte) => String.fromCharCode(byte)).join("");
	return btoa(binString);
}

export function base64Decode(str) {
	if (!str) return '';
	let clean = str.replace(/[\r\n\s]/g, '').replace(/-/g, '+').replace(/_/g, '/');
	while (clean.length % 4 !== 0) {
		clean += '=';
	}
	const binString = atob(clean);
	const bytes = Uint8Array.from(binString, (m) => m.charCodeAt(0));
	return new TextDecoder('utf-8').decode(bytes);
}

function isValidBase64(str) {
	const clean = str.replace(/[\r\n\s]/g, '');
	return clean.length % 4 !== 1 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(clean);
}

function safeDecodeURIComponent(str) {
	try {
		return decodeURIComponent(str);
	} catch {
		return str;
	}
}

// ==========================================
// 2. 统一多协议节点解析器（严格按填写的节点信息解析，不赋默认值）
// ==========================================

export function parseAlpnValue(raw) {
	if (!raw) return [];
	let items = [];
	if (Array.isArray(raw)) {
		items = raw;
	} else {
		let str = String(raw).trim();
		if (!str) return [];
		if (str.startsWith('[') && str.endsWith(']')) {
			str = str.slice(1, -1);
		}
		items = str.split(',');
	}
	return items
		.map(item => safeDecodeURIComponent(String(item).trim()).replace(/^['"]|['"]$/g, '').trim())
		.filter(Boolean);
}

export function parseVless(rawUri, envScv = false) {
	const match = rawUri.match(/^vless:\/\/([^@]+)@(\[[^\]]+\]|[^:?#]+):([0-9]+)(\?[^#]*)?(#.*)?$/i);
	if (!match) return null;

	const uuid = match[1];
	let server = match[2];
	if (server.startsWith('[') && server.endsWith(']')) {
		server = server.slice(1, -1);
	}
	const port = parseInt(match[3], 10);
	const searchParams = new URLSearchParams(match[4] ? match[4].slice(1) : '');
	const name = match[5] ? safeDecodeURIComponent(match[5].slice(1)).trim() : `${server}:${port}`;

	const security = (searchParams.get('security') || '').toLowerCase();
	const isTls = security === 'tls' || security === 'reality';
	const isReality = security === 'reality';
	const net = (searchParams.get('type') || '').toLowerCase();
	const sni = searchParams.get('sni') || searchParams.get('peer') || '';
	const fp = searchParams.get('fp') || searchParams.get('client-fingerprint') || '';
	const alpn = parseAlpnValue(searchParams.get('alpn'));

	const proxy = {
		name,
		type: 'vless',
		server,
		port,
		uuid,
		rawUri
	};

	// 仅当节点显式指定时才赋值
	if (searchParams.has('udp')) {
		proxy.udp = searchParams.get('udp') === '1' || searchParams.get('udp') === 'true';
	}
	if (isTls) proxy.tls = true;
	if (sni) proxy.sni = sni;
	if (fp) proxy.clientFingerprint = fp;
	if (alpn.length > 0) proxy.alpn = alpn;
	if (searchParams.get('allowInsecure') === '1' || searchParams.get('insecure') === '1' || envScv) {
		proxy.skipCertVerify = true;
	}
	if (searchParams.get('flow')) {
		proxy.flow = searchParams.get('flow');
	}

	if (isReality) {
		proxy.realityOpts = {};
		if (searchParams.get('pbk') || searchParams.get('publicKey')) {
			proxy.realityOpts.publicKey = searchParams.get('pbk') || searchParams.get('publicKey');
		}
		if (searchParams.get('sid') || searchParams.get('shortId')) {
			proxy.realityOpts.shortId = searchParams.get('sid') || searchParams.get('shortId');
		}
		if (searchParams.get('spx') || searchParams.get('spiderX')) {
			proxy.realityOpts.spiderX = searchParams.get('spx') || searchParams.get('spiderX');
		}
	}

	if (net && net !== 'tcp') {
		proxy.network = net;
		if (net === 'ws') {
			proxy.wsOpts = {};
			if (searchParams.get('path')) {
				proxy.wsOpts.path = searchParams.get('path');
			}
			if (searchParams.get('host')) {
				proxy.wsOpts.headers = { Host: searchParams.get('host') };
			}
		} else if (net === 'grpc') {
			const svc = searchParams.get('serviceName') || searchParams.get('service') || searchParams.get('path');
			if (svc) {
				proxy.grpcOpts = { serviceName: svc };
			}
		}
	}

	return proxy;
}

export function parseVmess(rawUri, envScv = false) {
	try {
		const content = rawUri.replace(/^vmess:\/\//i, '').trim();
		const jsonStr = base64Decode(content);
		const item = JSON.parse(jsonStr);

		const isTls = item.tls === 'tls' || item.tls === true || item.tls === '1';
		const net = (item.net || '').toLowerCase();
		const fp = item.fp || '';

		const proxy = {
			name: (item.ps || `${item.add}:${item.port}`).trim(),
			type: 'vmess',
			server: item.add,
			port: parseInt(item.port, 10),
			uuid: item.id,
			rawUri
		};

		if (item.aid !== undefined && item.aid !== null && item.aid !== '') {
			proxy.alterId = parseInt(item.aid, 10);
		}
		proxy.cipher = item.scy || 'auto';
		if (item.udp !== undefined) {
			proxy.udp = item.udp === true || item.udp === 'true' || item.udp === '1';
		}
		if (isTls) proxy.tls = true;
		if (item.sni || item.host) proxy.sni = item.sni || item.host;
		if (fp) proxy.clientFingerprint = fp;
		const alpn = parseAlpnValue(item.alpn);
		if (alpn.length > 0) proxy.alpn = alpn;
		if (envScv || item.skipCertVerify === true) proxy.skipCertVerify = true;

		if (net && net !== 'tcp') {
			proxy.network = net;
			if (net === 'ws') {
				proxy.wsOpts = {};
				if (item.path) proxy.wsOpts.path = item.path;
				if (item.host) proxy.wsOpts.headers = { Host: item.host };
			} else if (net === 'grpc') {
				const svc = item.path || item.serviceName;
				if (svc) proxy.grpcOpts = { serviceName: svc };
			} else if (net === 'h2' || net === 'http') {
				proxy.h2Opts = {};
				if (item.host) proxy.h2Opts.host = [item.host];
				if (item.path) proxy.h2Opts.path = item.path;
			}
		}

		return proxy;
	} catch {
		return null;
	}
}

export function parseTrojan(rawUri, envScv = false) {
	const match = rawUri.match(/^trojan:\/\/([^@]+)@(\[[^\]]+\]|[^:?#]+):([0-9]+)(\?[^#]*)?(#.*)?$/i);
	if (!match) return null;

	const password = safeDecodeURIComponent(match[1]);
	let server = match[2];
	if (server.startsWith('[') && server.endsWith(']')) {
		server = server.slice(1, -1);
	}
	const port = parseInt(match[3], 10);
	const searchParams = new URLSearchParams(match[4] ? match[4].slice(1) : '');
	const name = match[5] ? safeDecodeURIComponent(match[5].slice(1)).trim() : `${server}:${port}`;

	const sni = searchParams.get('sni') || searchParams.get('peer') || '';
	const net = (searchParams.get('type') || '').toLowerCase();
	const fp = searchParams.get('fp') || searchParams.get('client-fingerprint') || '';
	const alpn = parseAlpnValue(searchParams.get('alpn'));

	const proxy = {
		name,
		type: 'trojan',
		server,
		port,
		password,
		rawUri
	};

	if (searchParams.has('udp')) {
		proxy.udp = searchParams.get('udp') === '1' || searchParams.get('udp') === 'true';
	}
	if (sni) proxy.sni = sni;
	if (fp) proxy.clientFingerprint = fp;
	if (alpn.length > 0) proxy.alpn = alpn;
	if (searchParams.get('allowInsecure') === '1' || searchParams.get('insecure') === '1' || envScv) {
		proxy.skipCertVerify = true;
	}

	if (net && net !== 'tcp') {
		proxy.network = net;
		if (net === 'ws') {
			proxy.wsOpts = {};
			if (searchParams.get('path')) {
				proxy.wsOpts.path = searchParams.get('path');
			}
			if (searchParams.get('host')) {
				proxy.wsOpts.headers = { Host: searchParams.get('host') };
			}
		} else if (net === 'grpc') {
			const svc = searchParams.get('serviceName') || searchParams.get('service') || searchParams.get('path');
			if (svc) proxy.grpcOpts = { serviceName: svc };
		}
	}

	return proxy;
}

export function parseShadowsocks(rawUri) {
	let main = rawUri.replace(/^ss:\/\//i, '').trim();
	let name = '';
	const hashIdx = main.indexOf('#');
	if (hashIdx !== -1) {
		name = safeDecodeURIComponent(main.slice(hashIdx + 1)).trim();
		main = main.slice(0, hashIdx);
	}

	let searchParams = null;
	const qIdx = main.indexOf('?');
	if (qIdx !== -1) {
		searchParams = new URLSearchParams(main.slice(qIdx + 1));
		main = main.slice(0, qIdx);
	}

	let cipher = '', password = '', server = '', port = 0;

	if (main.includes('@')) {
		const atIdx = main.lastIndexOf('@');
		let userInfo = main.slice(0, atIdx);
		const serverPort = main.slice(atIdx + 1).replace(/\/$/, '');

		const plain = userInfo.includes(':');
		if (!plain) {
			try { userInfo = base64Decode(userInfo); } catch { return null; }
		}

		const colonIdx = userInfo.indexOf(':');
		if (colonIdx !== -1) {
			cipher = userInfo.slice(0, colonIdx);
			password = userInfo.slice(colonIdx + 1);
			if (plain) password = safeDecodeURIComponent(password);
		}

		const spMatch = serverPort.match(/^(\[[^\]]+\]|[^:?#]+):([0-9]+)$/);
		if (spMatch) {
			server = spMatch[1];
			if (server.startsWith('[') && server.endsWith(']')) {
				server = server.slice(1, -1);
			}
			port = parseInt(spMatch[2], 10);
		}
	} else {
		try {
			const decoded = base64Decode(main);
			const m = decoded.match(/^([^:]+):([^@]+)@(\[[^\]]+\]|[^:?#]+):([0-9]+)$/);
			if (m) {
				cipher = m[1];
				password = m[2];
				server = m[3];
				if (server.startsWith('[') && server.endsWith(']')) {
					server = server.slice(1, -1);
				}
				port = parseInt(m[4], 10);
			}
		} catch {}
	}

	if (!server || !port || !cipher) return null;
	if (!name) name = `${server}:${port}`;

	const proxy = {
		name,
		type: 'ss',
		server,
		port,
		cipher,
		password,
		rawUri
	};

	if (searchParams && searchParams.has('udp')) {
		proxy.udp = searchParams.get('udp') === '1' || searchParams.get('udp') === 'true';
	}

	if (searchParams && searchParams.has('plugin')) {
		const pluginStr = searchParams.get('plugin');
		const parts = pluginStr.split(';');
		proxy.plugin = parts[0] === 'obfs-local' ? 'obfs' : parts[0];
		proxy.pluginOpts = {};
		for (let i = 1; i < parts.length; i++) {
			const [key, ...value] = parts[i].split('=');
			let k = key;
			if (proxy.plugin === 'obfs' && key === 'obfs') k = 'mode';
			if (proxy.plugin === 'obfs' && key === 'obfs-host') k = 'host';
			if (k) setConfigValue(proxy.pluginOpts, k, value.length ? value.join('=') : true);
		}
	}

	return proxy;
}

export function parseShadowsocksR(rawUri) {
	try {
		const content = base64Decode(rawUri.replace(/^ssr:\/\//i, '').trim());
		const parts = content.split('/?');
		const mainMatch = parts[0].match(/^(\[[^\]]+\]|[^:]+):(\d+):([^:]+):([^:]+):([^:]+):([^/]+)$/);
		if (!mainMatch) return null;

		const server = mainMatch[1].startsWith('[') && mainMatch[1].endsWith(']')
			? mainMatch[1].slice(1, -1)
			: mainMatch[1];
		const port = parseInt(mainMatch[2], 10);
		const protocol = mainMatch[3];
		const cipher = mainMatch[4];
		const obfs = mainMatch[5];
		const password = base64Decode(mainMatch[6]);

		let name = `${server}:${port}`;
		let obfsParam = '';
		let protoParam = '';

		if (parts[1]) {
			const params = new URLSearchParams(parts[1]);
			if (params.get('remarks')) {
				name = base64Decode(params.get('remarks')).trim();
			}
			if (params.get('obfsparam')) {
				obfsParam = base64Decode(params.get('obfsparam'));
			}
			if (params.get('protoparam')) {
				protoParam = base64Decode(params.get('protoparam'));
			}
		}

		return {
			name,
			type: 'ssr',
			server,
			port,
			cipher,
			password,
			protocol,
			protocolParam: protoParam,
			obfs,
			obfsParam,
			rawUri
		};
	} catch {
		return null;
	}
}

export function parseHysteria2(rawUri) {
	const clean = rawUri.replace(/^(hysteria2|hy2):\/\//i, '').trim();
	const match = clean.match(/^([^@]+)@(\[[^\]]+\]|[^:?#]+):([0-9, \-]+)(\?[^#]*)?(#.*)?$/i);
	if (!match) return null;

	const password = safeDecodeURIComponent(match[1]);
	let server = match[2];
	if (server.startsWith('[') && server.endsWith(']')) {
		server = server.slice(1, -1);
	}
	const portStr = match[3];
	const port = parseInt(portStr.split(',')[0].split('-')[0], 10);
	const searchParams = new URLSearchParams(match[4] ? match[4].slice(1) : '');
	const name = match[5] ? safeDecodeURIComponent(match[5].slice(1)).trim() : `${server}:${port}`;

	const proxy = {
		name,
		type: 'hysteria2',
		server,
		port,
		password,
		rawUri
	};

	if (searchParams.get('sni')) proxy.sni = searchParams.get('sni');
	const hy2Alpn = parseAlpnValue(searchParams.get('alpn'));
	if (hy2Alpn.length > 0) proxy.alpn = hy2Alpn;
	if (searchParams.get('insecure') === '1') proxy.skipCertVerify = true;

	if (portStr.includes(',') || portStr.includes('-')) {
		proxy.ports = portStr;
	}

	if (searchParams.get('obfs')) {
		proxy.obfs = searchParams.get('obfs');
		proxy.obfsPassword = searchParams.get('obfs-password') || '';
	}

	return proxy;
}

export function parseTuic(rawUri) {
	const clean = rawUri.replace(/^tuic:\/\//i, '').trim();
	const match = clean.match(/^([^:]+):([^@]+)@(\[[^\]]+\]|[^:?#]+):([0-9]+)(\?[^#]*)?(#.*)?$/i);
	if (!match) return null;

	const uuid = match[1];
	const password = safeDecodeURIComponent(match[2]);
	let server = match[3];
	if (server.startsWith('[') && server.endsWith(']')) {
		server = server.slice(1, -1);
	}
	const port = parseInt(match[4], 10);
	const searchParams = new URLSearchParams(match[5] ? match[5].slice(1) : '');
	const name = match[6] ? safeDecodeURIComponent(match[6].slice(1)).trim() : `${server}:${port}`;

	const proxy = {
		name,
		type: 'tuic',
		server,
		port,
		uuid,
		password,
		rawUri
	};

	if (searchParams.get('sni')) proxy.sni = searchParams.get('sni');
	const tuicAlpn = parseAlpnValue(searchParams.get('alpn'));
	if (tuicAlpn.length > 0) proxy.alpn = tuicAlpn;
	if (searchParams.get('allow_insecure') === '1' || searchParams.get('insecure') === '1') {
		proxy.skipCertVerify = true;
	}
	if (searchParams.get('congestion_controller')) {
		proxy.congestionController = searchParams.get('congestion_controller');
	}
	if (searchParams.get('udp_relay_mode')) {
		proxy.udpRelayMode = searchParams.get('udp_relay_mode');
	}

	return proxy;
}

function getMasqueOption(options, field) {
	if (Object.hasOwn(options, field)) return options[field];
	let value = options;
	for (const key of field.split('.')) {
		if (typeof value === 'string' && value.startsWith('{') && value.endsWith('}')) {
			value = parseInlineDict(value.slice(1, -1));
		}
		if (!isObject(value) || !Object.hasOwn(value, key)) return undefined;
		value = value[key];
	}
	return value;
}

function readMasqueOptions(proxy, options, envScv = false) {
	for (const [field, property, kind] of MASQUE_FIELDS) {
		let value = getMasqueOption(options, field);
		if (value === undefined || value === null) continue;

		if (kind === 'boolean') {
			const text = String(value).toLowerCase();
			if (!['true', 'false', '1', '0'].includes(text)) return null;
			value = text === 'true' || text === '1';
		} else if (kind === 'integer') {
			if (!/^[0-9]+$/.test(String(value))) return null;
			value = Number(value);
			if (!Number.isSafeInteger(value) || (field === 'mtu' && value === 0)) return null;
		} else if (kind === 'list') {
			if (!Array.isArray(value)) {
				if (typeof value !== 'string') return null;
				value = value.trim();
				if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
				value = value.split(',');
			}
			if (value.some(item => typeof item !== 'string')) return null;
			value = value.map(item => item.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
		} else {
			if (kind === 'bandwidth' && typeof value === 'number' && Number.isFinite(value)) value = String(value);
			if (typeof value !== 'string') return null;
			if (!value.trim()) continue;
			// URLSearchParams 会把未转义的 + 当作空格；Base64 密钥中的空格还原为 +。
			value = field === 'private-key' || field === 'public-key' ? value.replaceAll(' ', '+') : value.trim();
			// Stash labels its HTTP/3 MASQUE transport "h3"; Mihomo uses "quic".
			if (field === 'network' && value.toLowerCase() === 'h3') value = 'quic';
		}
		proxy[property] = value;
	}

	if (!proxy.privateKey || !proxy.publicKey) return null;
	if (!Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) return null;
	if (proxy.network && !['quic', 'h2', 'h3-l4proxy'].includes(proxy.network)) return null;
	if (proxy.network !== 'h3-l4proxy' && !proxy.ip && !proxy.ipv6) return null;
	if (proxy.network === 'h3-l4proxy' && proxy.udp === true) return null;
	for (const [field, family, maxPrefix] of [['ip', 4, 32], ['ipv6', 6, 128]]) {
		if (!proxy[field]) continue;
		const parts = proxy[field].split('/');
		if (parts.length > 2 || (parts.length === 2 && (!/^[0-9]+$/.test(parts[1]) || Number(parts[1]) > maxPrefix))) return null;
		const address = parts[0];
		if (family === 4) {
			if (address.split('.').length !== 4 || !address.split('.').every(part => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255)) return null;
		} else {
			try { if (!address.includes(':') || !new URL('https://[' + address + ']').hostname.startsWith('[')) return null; }
			catch { return null; }
		}
	}
	if (envScv) proxy.skipCertVerify = true;
	return proxy;
}

function masqueOptionsToClash(proxy) {
	const options = {};
	for (const [field, property] of MASQUE_FIELDS) {
		if (proxy[property] === undefined) continue;
		const path = field.split('.');
		const leaf = path.pop();
		let target = options;
		for (const key of path) {
			if (!target[key]) target[key] = {};
			target = target[key];
		}
		target[leaf] = proxy[property];
	}
	return options;
}

export function parseMasque(rawUri, envScv = false) {
	try {
		const url = new URL(rawUri);
		if (url.protocol !== 'masque:' || !url.hostname || url.username || url.password) return null;
		if (url.pathname && url.pathname !== '/') return null;
		const server = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
		const options = Object.fromEntries(url.searchParams);
		const dns = url.searchParams.getAll('dns');
		if (dns.length > 1) options.dns = dns;
		const proxy = {
			name: safeDecodeURIComponent(url.hash.slice(1)).trim() || server + ':' + url.port,
			type: 'masque',
			server,
			port: Number(url.port),
			rawUri
		};
		return readMasqueOptions(proxy, options, envScv);
	} catch {
		return null;
	}
}

function normalizeMasqueKey(value) {
	if (typeof value !== 'string') return value;
	return value.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s+/g, '');
}

function parseUsqueConfig(config, name) {
	if (!isObject(config)) return [];
	const options = {
		...config,
		'private-key': normalizeMasqueKey(config.private_key),
		'public-key': normalizeMasqueKey(config.endpoint_pub_key),
		ip: config.ipv4,
		ipv6: config.ipv6,
		udp: config.udp ?? true
	};
	const nodes = [];
	for (const [field, network, label] of [
		['endpoint_v4', 'quic', 'QUIC IPv4'],
		['endpoint_v6', 'quic', 'QUIC IPv6'],
		['endpoint_h2_v4', 'h2', 'H2 IPv4'],
		['endpoint_h2_v6', 'h2', 'H2 IPv6']
	]) {
		if (typeof config[field] !== 'string') continue;
		const endpoint = parseHostPort(config[field].trim());
		if (!endpoint) continue;
		const proxy = readMasqueOptions({
			name: (typeof config.name === 'string' ? config.name : name) + ' ' + label,
			type: 'masque',
			server: endpoint.host,
			port: endpoint.port ?? config.port ?? 443
		}, { ...options, network });
		if (!proxy) continue;
		const parsed = parseMasque(nodeToUri(proxy));
		if (parsed) nodes.push(parsed);
	}
	return nodes;
}

export function importMasqueConfig(content, filename = 'MASQUE') {
	if (typeof content !== 'string' || !content.trim()) throw new Error('请选择包含 MASQUE 配置的 JSON 或 YAML 文件');
	if (new TextEncoder().encode(content).byteLength > MAX_MASQUE_IMPORT_BYTES) throw new Error('文件不能超过 1 MiB');
	const text = content.replace(/^\uFEFF/, '').trim();
	const name = typeof filename === 'string' ? filename.replace(/\.(?:json|ya?ml)$/i, '').trim() || 'MASQUE' : 'MASQUE';
	let nodes;
	if (text.startsWith('{') || text.startsWith('[')) {
		let data;
		try { data = JSON.parse(text); } catch { throw new Error('JSON 格式无效，请选择完整的 usque 配置文件'); }
		if (isObject(data) && Array.isArray(data.proxies)) {
			nodes = data.proxies.filter(item => isObject(item) && item.type === 'masque').map(mapDictToProxy).filter(Boolean);
		} else {
			const configs = Array.isArray(data) ? data : [data];
			nodes = configs.flatMap((config, index) => parseUsqueConfig(config, name + (configs.length > 1 ? ' ' + (index + 1) : '')));
		}
	} else {
		nodes = parseClashProxies(text).filter(node => node.type === 'masque');
	}
	const links = processNodes(nodes).map(nodeToUri);
	if (links.length === 0) throw new Error('未找到有效 MASQUE 节点，请检查密钥、端点和 ip/ipv6 地址');
	return links;
}

async function handleMasqueImportRequest(request) {
	const headers = { 'Cache-Control': 'no-store' };
	if (request.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { ...headers, Allow: 'POST' } });
	let payload;
	try {
		const body = await request.text();
		if (new TextEncoder().encode(body).byteLength > MAX_MASQUE_IMPORT_BYTES * 2) {
			return Response.json({ error: '文件不能超过 1 MiB' }, { status: 413, headers });
		}
		payload = JSON.parse(body);
	} catch {
		return Response.json({ error: '请求必须包含 JSON 格式的 content 和 filename' }, { status: 400, headers });
	}
	try {
		const links = importMasqueConfig(payload?.content, payload?.filename);
		return Response.json({ links }, { headers });
	} catch (error) {
		return Response.json({ error: error.message }, { status: 400, headers });
	}
}

export function parseNode(line, envScv = false) {
	if (!line) return null;
	const str = line.trim();
	if (!str || str.startsWith('#') || str.startsWith('//')) return null;

	const lower = str.toLowerCase();
	if (lower.startsWith('vless://')) return parseVless(str, envScv);
	if (lower.startsWith('vmess://')) return parseVmess(str, envScv);
	if (lower.startsWith('trojan://')) return parseTrojan(str, envScv);
	if (lower.startsWith('ss://')) return parseShadowsocks(str);
	if (lower.startsWith('ssr://')) return parseShadowsocksR(str);
	if (lower.startsWith('hysteria2://') || lower.startsWith('hy2://') || lower.startsWith('tuic://')) {
		const node = lower.startsWith('tuic://') ? parseTuic(str) : parseHysteria2(str);
		if (node && envScv) node.skipCertVerify = true;
		return node;
	}
	if (lower.startsWith('masque://')) return parseMasque(str, envScv);

	return null;
}

export function formatHostForUri(server) {
	if (!server) return '';
	if (server.includes(':') && !server.startsWith('[')) {
		return `[${server}]`;
	}
	return server;
}

export function nodeToUri(node) {
	if (node.type === 'masque') {
		const params = new URLSearchParams();
		for (const [field, property] of MASQUE_FIELDS) {
			const value = node[property];
			if (value === undefined) continue;
			if (Array.isArray(value)) {
				for (const item of value) params.append(field, item);
			} else {
				params.set(field, String(value));
			}
		}
		return 'masque://' + formatHostForUri(node.server) + ':' + node.port + '?' + params.toString() + '#' + encodeURIComponent(node.name || '');
	}

	if (node.rawUri) return node.rawUri;

	const host = formatHostForUri(node.server);

	if (node.type === 'vmess') {
		const vmessObj = {
			v: "2",
			ps: node.name,
			add: node.server,
			port: String(node.port),
			id: node.uuid,
			aid: String(node.alterId || 0),
			scy: node.cipher || "auto",
			net: node.network || "tcp",
			type: "none",
			host: node.wsOpts?.headers?.Host || node.h2Opts?.host?.[0] || node.sni || "",
			path: node.grpcOpts?.serviceName || node.wsOpts?.path || node.h2Opts?.path || "",
			tls: node.tls ? "tls" : "",
			sni: node.sni || "",
			fp: node.clientFingerprint || ""
		};
		if (Array.isArray(node.alpn) && node.alpn.length > 0) vmessObj.alpn = node.alpn.join(',');
		if (node.udp !== undefined) vmessObj.udp = node.udp;
		if (node.skipCertVerify) vmessObj.skipCertVerify = true;
		return `vmess://${base64Encode(JSON.stringify(vmessObj))}`;
	}

	if (node.type === 'vless') {
		const params = new URLSearchParams();
		params.set('encryption', 'none');
		if (node.tls) {
			params.set('security', node.realityOpts ? 'reality' : 'tls');
		}
		if (node.sni) params.set('sni', node.sni);
		if (node.clientFingerprint) params.set('fp', node.clientFingerprint);
		if (Array.isArray(node.alpn) && node.alpn.length > 0) params.set('alpn', node.alpn.join(','));
		if (node.network) params.set('type', node.network);
		if (node.wsOpts?.path) params.set('path', node.wsOpts.path);
		if (node.wsOpts?.headers?.Host) params.set('host', node.wsOpts.headers.Host);
		if (node.grpcOpts?.serviceName) params.set('serviceName', node.grpcOpts.serviceName);
		if (node.realityOpts?.publicKey) params.set('pbk', node.realityOpts.publicKey);
		if (node.realityOpts?.shortId) params.set('sid', node.realityOpts.shortId);
		if (node.realityOpts?.spiderX) params.set('spx', node.realityOpts.spiderX);
		if (node.flow) params.set('flow', node.flow);
		if (node.udp === true) params.set('udp', '1');
		else if (node.udp === false) params.set('udp', '0');
		if (node.skipCertVerify) params.set('allowInsecure', '1');

		return `vless://${node.uuid}@${host}:${node.port}?${params.toString()}#${encodeURIComponent(node.name)}`;
	}

	if (node.type === 'trojan') {
		const params = new URLSearchParams();
		params.set('security', 'tls');
		if (node.sni) params.set('sni', node.sni);
		if (node.clientFingerprint) params.set('fp', node.clientFingerprint);
		if (Array.isArray(node.alpn) && node.alpn.length > 0) params.set('alpn', node.alpn.join(','));
		if (node.network) params.set('type', node.network);
		if (node.wsOpts?.path) params.set('path', node.wsOpts.path);
		if (node.wsOpts?.headers?.Host) params.set('host', node.wsOpts.headers.Host);
		if (node.grpcOpts?.serviceName) params.set('serviceName', node.grpcOpts.serviceName);
		if (node.udp === true) params.set('udp', '1');
		else if (node.udp === false) params.set('udp', '0');
		if (node.skipCertVerify) params.set('allowInsecure', '1');
		return `trojan://${encodeURIComponent(node.password)}@${host}:${node.port}?${params.toString()}#${encodeURIComponent(node.name)}`;
	}

	if (node.type === 'ss') {
		const userInfo = base64Encode(`${node.cipher}:${node.password}`).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
		const params = new URLSearchParams();
		if (node.plugin) {
			const obfs = node.plugin === 'obfs';
			const parts = [obfs ? 'obfs-local' : node.plugin];
			for (const [key, value] of Object.entries(node.pluginOpts || {})) {
				const k = obfs && key === 'mode' ? 'obfs' : obfs && key === 'host' ? 'obfs-host' : key;
				if (value !== false) parts.push(value === true ? k : k + '=' + value);
			}
			params.set('plugin', parts.join(';'));
		}
		if (node.udp !== undefined) params.set('udp', node.udp ? '1' : '0');
		const query = params.size ? '/?' + params : '';
		return `ss://${userInfo}@${host}:${node.port}${query}#${encodeURIComponent(node.name)}`;
	}

	if (node.type === 'ssr') {
		const passB64 = base64Encode(node.password || '');
		const mainStr = `${host}:${node.port}:${node.protocol || 'origin'}:${node.cipher || 'none'}:${node.obfs || 'plain'}:${passB64}`;
		const params = new URLSearchParams();
		if (node.name) params.set('remarks', base64Encode(node.name));
		if (node.obfsParam) params.set('obfsparam', base64Encode(node.obfsParam));
		if (node.protocolParam) params.set('protoparam', base64Encode(node.protocolParam));
		const full = `${mainStr}/?${params.toString()}`;
		return `ssr://${base64Encode(full)}`;
	}

	if (node.type === 'hysteria2') {
		const params = new URLSearchParams();
		if (node.sni) params.set('sni', node.sni);
		if (Array.isArray(node.alpn) && node.alpn.length > 0) params.set('alpn', node.alpn.join(','));
		if (node.skipCertVerify) params.set('insecure', '1');
		if (node.obfs) {
			params.set('obfs', node.obfs);
			if (node.obfsPassword) params.set('obfs-password', node.obfsPassword);
		}
		return `hysteria2://${encodeURIComponent(node.password)}@${host}:${node.ports || node.port}?${params.toString()}#${encodeURIComponent(node.name)}`;
	}

	if (node.type === 'tuic') {
		const params = new URLSearchParams();
		if (node.sni) params.set('sni', node.sni);
		if (Array.isArray(node.alpn) && node.alpn.length > 0) params.set('alpn', node.alpn.join(','));
		if (node.skipCertVerify) params.set('allow_insecure', '1');
		if (node.congestionController) params.set('congestion_controller', node.congestionController);
		if (node.udpRelayMode) params.set('udp_relay_mode', node.udpRelayMode);
		const query = params.toString() ? `?${params.toString()}` : '';
		return `tuic://${node.uuid || ''}:${encodeURIComponent(node.password || '')}@${host}:${node.port}${query}#${encodeURIComponent(node.name || '')}`;
	}

	return '';
}

// 只修改需要同步的名称或证书开关，保留客户端专有的扩展参数。
function updateOriginalLink(node, rename, scv) {
	if (!node.rawUri || node.type === 'masque') return;
	if (node.type === 'vmess') {
		const data = JSON.parse(base64Decode(node.rawUri.slice(8)));
		if (rename) data.ps = node.name;
		if (scv) data.skipCertVerify = true;
		node.rawUri = 'vmess://' + base64Encode(JSON.stringify(data));
	} else if (node.type === 'ssr') {
		const [main, query] = base64Decode(node.rawUri.slice(6)).split('/?');
		const params = new URLSearchParams(query);
		params.set('remarks', base64Encode(node.name));
		node.rawUri = 'ssr://' + base64Encode(main + '/?' + params);
	} else {
		const hash = node.rawUri.indexOf('#');
		let base = hash < 0 ? node.rawUri : node.rawUri.slice(0, hash);
		const fragment = hash < 0 ? '' : node.rawUri.slice(hash);
		if (scv) {
			const key = node.type === 'tuic' ? 'allow_insecure' : node.type === 'hysteria2' ? 'insecure' : 'allowInsecure';
			const query = base.indexOf('?');
			const params = new URLSearchParams(query < 0 ? '' : base.slice(query + 1));
			if (params.has('insecure')) params.set('insecure', '1');
			params.set(key, '1');
			base = (query < 0 ? base : base.slice(0, query)) + '?' + params;
		}
		node.rawUri = base + (rename ? '#' + encodeURIComponent(node.name) : fragment);
	}
}

export function processNodes(rawNodes) {
	const unique = [];
	const seenSignatures = new Set();
	const nameCounts = new Map();
	const usedNames = new Set();
	const canonicalize = value => Array.isArray(value) ? value.map(canonicalize) : isObject(value)
		? Object.fromEntries(Object.keys(value).filter(key => value[key] !== undefined).sort().map(key => [key, canonicalize(value[key])]))
		: value;

	for (const node of rawNodes) {
		if (!node || !node.server || !node.port) continue;
		const { name: originalName, rawUri, ...settings } = node;
		const sig = JSON.stringify(canonicalize(settings));
		if (seenSignatures.has(sig)) continue;
		seenSignatures.add(sig);

		const baseName = originalName || `${node.type}-${node.server}:${node.port}`;
		let name = baseName;
		let count = nameCounts.get(baseName) || 1;
		while (usedNames.has(name)) name = baseName + ' ' + (++count);
		nameCounts.set(baseName, count);
		usedNames.add(name);
		node.name = name;
		if (name !== originalName) updateOriginalLink(node, true, false);
		unique.push(node);
	}
	return unique;
}

function applyDialerProxyDirectives(nodes, directives) {
	if (!directives || directives.length === 0) return;

	const nodeByName = new Map(nodes.map(node => [node.name, node]));
	const rulesByOutputName = new Map();
	const conflictedNames = new Set();

	for (const directive of directives) {
		let value = directive.slice(DIALER_PROXY_PREFIX.length).trim();
		let outputName = '';
		const aliasSeparator = value.lastIndexOf('#');
		if (aliasSeparator !== -1) {
			outputName = value.slice(aliasSeparator + 1).trim();
			value = value.slice(0, aliasSeparator).trim();
			if (!outputName) continue;
		}

		const commaIndex = value.indexOf(',');
		if (commaIndex <= 0 || commaIndex === value.length - 1 || value.indexOf(',', commaIndex + 1) !== -1) continue;

		const targetName = value.slice(0, commaIndex).trim();
		const dialerName = value.slice(commaIndex + 1).trim();
		if (!targetName || !dialerName || targetName === dialerName) continue;
		if (!nodeByName.has(targetName) || !nodeByName.has(dialerName)) continue;

		if (!outputName) {
			const regionCode = getNodeRegionCode(dialerName);
			if (!regionCode) continue;
			outputName = `${targetName}-${regionCode}`;
		}

		const finalName = outputName;
		if (nodeByName.has(finalName)) continue;
		if (conflictedNames.has(finalName)) continue;

		const existingRule = rulesByOutputName.get(finalName);
		if (existingRule && (existingRule.targetName !== targetName || existingRule.dialerName !== dialerName)) {
			rulesByOutputName.delete(finalName);
			conflictedNames.add(finalName);
		} else {
			rulesByOutputName.set(finalName, { targetName, dialerName });
		}
	}

	// 循环关系中的规则不应用；不影响指向循环外节点的其他规则。
	const mappings = new Map([...rulesByOutputName].map(([name, rule]) => [name, rule.dialerName]));
	const cyclicNames = new Set();
	for (const startName of mappings.keys()) {
		const path = [];
		const seenAt = new Map();
		let currentName = startName;
		while (mappings.has(currentName)) {
			if (seenAt.has(currentName)) {
				for (let i = seenAt.get(currentName); i < path.length; i++) {
					cyclicNames.add(path[i]);
				}
				break;
			}
			seenAt.set(currentName, path.length);
			path.push(currentName);
			currentName = mappings.get(currentName);
		}
	}

	for (const name of cyclicNames) rulesByOutputName.delete(name);
	for (const [finalName, rule] of rulesByOutputName) {
		const sourceNode = nodeByName.get(rule.targetName);
		nodes.push({ ...sourceNode, name: finalName, dialerProxy: rule.dialerName });
	}
}

function parseCfipTarget(rawToken) {
	const token = (rawToken || '').trim();
	if (!token) return null;

	let hostPort = token;
	let label = '';
	const hashIdx = token.lastIndexOf('#');
	if (hashIdx !== -1) {
		label = token.slice(hashIdx + 1).trim();
		hostPort = token.slice(0, hashIdx).trim();
	}
	const endpoint = parseHostPort(hostPort);
	if (!endpoint) return null;
	const { host } = endpoint;
	const isValidHost = /^[0-9A-Za-z.-]+$/.test(host) && host.includes('.') && !host.includes('..');
	const isValidIpv6 = host.includes(':') && /^[0-9A-Fa-f:]+$/.test(host);
	return isValidHost || isValidIpv6 ? { ...endpoint, label } : null;
}

// 仅在 IPv6 使用方括号时才拆分端口，避免误读裸地址的最后一段。
function parseHostPort(hostPort) {
	if (!hostPort) return null;
	let host = '';
	let port = null;
	if (hostPort.startsWith('[')) {
		const m = hostPort.match(/^\[([^\]]+)\](?::([0-9]+))?$/);
		if (!m) return null;
		host = m[1].trim();
		port = m[2] ? parseInt(m[2], 10) : null;
	} else {
		const firstColon = hostPort.indexOf(':');
		const lastColon = hostPort.lastIndexOf(':');
		if (firstColon !== -1 && firstColon === lastColon) {
			const maybePort = hostPort.slice(firstColon + 1);
			if (!/^[0-9]+$/.test(maybePort)) return null;
			host = hostPort.slice(0, firstColon).trim();
			port = parseInt(maybePort, 10);
		} else {
			host = hostPort;
		}
	}

	if (!host || /[\s/?#@\[\]]/.test(host)) return null;
	if (port !== null && (Number.isNaN(port) || port < 1 || port > 65535)) return null;
	return { host, port };
}

function isCdnEligibleNode(node) {
	if (!node || node.realityOpts) return false;
	if (node.type !== 'trojan' && node.type !== 'vless' && node.type !== 'vmess') return false;
	if (node.type !== 'trojan' && !node.tls) return false;
	return ['ws', 'grpc', 'httpupgrade', 'h2', 'http'].includes((node.network || '').toLowerCase());
}

function matchesCfipRule(node, matcher, explicitMatcher) {
	if (!node || node.realityOpts) return false;
	if (!explicitMatcher || matcher === '*' || matcher.toLowerCase() === 'all') {
		return isCdnEligibleNode(node);
	}
	const candidates = [
		node.name || '',
		node.server || '',
		node.sni || '',
		node.wsOpts?.headers?.Host || ''
	].filter(Boolean);

	const lowerMatcher = matcher.toLowerCase();
	if (candidates.some(c => c.toLowerCase() === lowerMatcher)) {
		return true;
	}
	if (matcher.startsWith('(?') || /[|*+?()[\]^$]/.test(matcher)) {
		return candidates.some(c => matchRegex(matcher, c));
	}
	return candidates.some(c => c.toLowerCase().includes(lowerMatcher));
}

function cloneNodeWithCfipTarget(sourceNode, target, cloneName) {
	const cloned = { ...sourceNode, name: cloneName };
	delete cloned.rawUri;

	const originHost = sourceNode.sni || sourceNode.server;
	cloned.server = target.host;
	if (target.port) {
		cloned.port = target.port;
	}
	if (Array.isArray(sourceNode.alpn)) {
		cloned.alpn = [...sourceNode.alpn];
	}
	if (!cloned.sni && originHost && cloned.type !== 'ss' && cloned.type !== 'ssr') {
		cloned.sni = originHost;
	}
	if (sourceNode.wsOpts) {
		cloned.wsOpts = {
			...sourceNode.wsOpts,
			headers: { ...(sourceNode.wsOpts.headers || {}) }
		};
		if (!cloned.wsOpts.headers.Host && originHost) {
			cloned.wsOpts.headers.Host = originHost;
		}
	}
	if (sourceNode.grpcOpts) {
		cloned.grpcOpts = { ...sourceNode.grpcOpts };
	}
	if (sourceNode.h2Opts) {
		cloned.h2Opts = {
			...sourceNode.h2Opts,
			host: Array.isArray(sourceNode.h2Opts.host) && sourceNode.h2Opts.host.length > 0
				? [...sourceNode.h2Opts.host]
				: (originHost ? [originHost] : undefined)
		};
	}
	if (sourceNode.realityOpts) {
		cloned.realityOpts = { ...sourceNode.realityOpts };
	}
	if (sourceNode.pluginOpts) {
		cloned.pluginOpts = { ...sourceNode.pluginOpts };
	}
	return cloned;
}

export function applyCfipDirectives(nodes, directives) {
	if (!Array.isArray(nodes) || !Array.isArray(directives) || directives.length === 0) return;

	const sourceNodes = [...nodes];
	const replacedNodes = new Set();
	const usedNames = new Set(nodes.map(n => n.name));
	const makeSig = (n) => `${n.type}://${n.server}:${n.port}/${n.uuid || n.password || n.cipher || ''}/${n.sni || ''}/${n.wsOpts?.path || ''}`;
	const seenSigs = new Set(nodes.map(makeSig));

	for (const directive of directives) {
		if (!directive || !directive.toLowerCase().startsWith(CFIP_PREFIX)) continue;
		let body = directive.slice(CFIP_PREFIX.length).trim();
		if (!body) continue;

		let replaceMode = false;
		if (/^replace\s*:/i.test(body)) {
			replaceMode = true;
			body = body.replace(/^replace\s*:/i, '').trim();
		}

		let explicitMatcher = false;
		let matcher = '*';
		let targetSpec = body;
		const arrowIdx = body.indexOf('=>');
		if (arrowIdx !== -1) {
			explicitMatcher = true;
			matcher = body.slice(0, arrowIdx).trim();
			targetSpec = body.slice(arrowIdx + 2).trim();
			if (!matcher) continue;
		}

		const targets = targetSpec
			.split(/[,;\n]+/)
			.map(parseCfipTarget)
			.filter(Boolean);
		if (targets.length === 0) continue;

		for (const sourceNode of sourceNodes) {
			if (!matchesCfipRule(sourceNode, matcher, explicitMatcher)) continue;
			let addedForSource = 0;

			for (const target of targets) {
				const keepOriginalName = replaceMode && targets.length === 1 && !target.label && !replacedNodes.has(sourceNode);
				const tag = target.label || target.host;
				const baseName = keepOriginalName ? sourceNode.name : `${sourceNode.name}-${tag}`;
				let cloneName = baseName;
				if (!keepOriginalName) {
					let dupCount = 2;
					while (usedNames.has(cloneName)) {
						cloneName = `${baseName} ${dupCount++}`;
					}
				}

				const cloned = cloneNodeWithCfipTarget(sourceNode, target, cloneName);
				const sig = makeSig(cloned);
				if (seenSigs.has(sig)) continue;

				seenSigs.add(sig);
				usedNames.add(cloneName);
				if (keepOriginalName) {
					const idx = nodes.indexOf(sourceNode);
					if (idx !== -1) {
						nodes[idx] = cloned;
						addedForSource++;
						continue;
					}
				}
				nodes.push(cloned);
				addedForSource++;
			}

			if (replaceMode && addedForSource > 0) {
				replacedNodes.add(sourceNode);
			}
		}
	}

	if (replacedNodes.size > 0) {
		for (let i = nodes.length - 1; i >= 0; i--) {
			if (replacedNodes.has(nodes[i])) {
				nodes.splice(i, 1);
			}
		}
	}
}

// ==========================================
// 3. 远程 Clash YAML 订阅节点提取器
// ==========================================

export function parseClashProxies(yamlText) {
	if (!yamlText || !yamlText.includes('proxies:')) return [];
	const lines = yamlText.split(/\r?\n/);
	let inProxies = false;
	let proxyItemIndent = null;
	const proxies = [];
	let currentProxyLines = [];

	for (let i = 0; i < lines.length; i++) {
		const line = lines[i];

		if (/^proxies\s*:/i.test(line)) {
			inProxies = true;
			proxyItemIndent = null;
			continue;
		}

		if (inProxies) {
			if (/^[a-zA-Z0-9_-]+\s*:/i.test(line) && !line.startsWith(' ') && !line.startsWith('\t')) {
				break;
			}

			const listMatch = line.match(/^(\s*)-\s+/);
			if (listMatch && (proxyItemIndent === null || listMatch[1].length <= proxyItemIndent)) {
				if (proxyItemIndent === null) {
					proxyItemIndent = listMatch[1].length;
				}
				if (currentProxyLines.length > 0) {
					const p = parseSingleClashProxy(currentProxyLines);
					if (p) proxies.push(p);
					currentProxyLines = [];
				}
			}
			if (line.trim()) {
				currentProxyLines.push(line);
			}
		}
	}

	if (currentProxyLines.length > 0) {
		const p = parseSingleClashProxy(currentProxyLines);
		if (p) proxies.push(p);
	}

	return proxies;
}

function parseSingleClashProxy(lines) {
	if (!lines || lines.length === 0) return null;
	const firstLine = lines[0].replace(/^\s*-\s*/, '').trim();

	if (firstLine.startsWith('{') && firstLine.endsWith('}')) {
		return parseInlineClashProxy(firstLine);
	}
	// MASQUE 的 smux.brutal-opts 等配置需要解析任意层级，而非固定两层缩进。
	const itemPrefix = lines[0].match(/^\s*-\s*/);
	if (!itemPrefix) return null;
	const itemIndent = itemPrefix[0].length;
	const mapLines = lines.map((line, index) => index === 0 ? firstLine : line.slice(itemIndent));
	if (mapLines.some(line => /^type\s*:\s*['"]?masque['"]?\s*(?:#.*)?$/i.test(line))) {
		return mapDictToProxy(parseYaml(mapLines.join('\n')));
	}

	const dict = {};
	let currentSubObjKey = null;
	let currentSubSubObjKey = null;

	for (let i = 0; i < lines.length; i++) {
		const rawLine = lines[i];
		if (i > 0 && currentSubObjKey && /^\s+-\s+/.test(rawLine)) {
			let item = rawLine.replace(/^\s+-\s+/, '').trim();
			if ((item.startsWith('"') && item.endsWith('"')) || (item.startsWith("'") && item.endsWith("'"))) {
				item = item.slice(1, -1);
			}
			if (!Array.isArray(dict[currentSubObjKey])) {
				dict[currentSubObjKey] = [];
			}
			if (item) dict[currentSubObjKey].push(item);
			continue;
		}

		const line = rawLine.replace(/^\s*-\s*/, '');
		const indent = rawLine.search(/\S/);
		const colonIdx = line.indexOf(':');
		if (colonIdx === -1) continue;

		const key = line.slice(0, colonIdx).trim();
		if (!isSafeConfigKey(key)) { currentSubObjKey = null; currentSubSubObjKey = null; continue; }
		let val = line.slice(colonIdx + 1).trim();

		if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
			val = parseYamlValue(val);
		}

		if (indent <= 4 && !rawLine.startsWith('      ')) {
			if (val === '') {
				currentSubObjKey = key;
				dict[currentSubObjKey] = {};
			} else {
				currentSubObjKey = null;
				dict[key] = val;
			}
		} else if (currentSubObjKey) {
			if (val === '') {
				currentSubSubObjKey = key;
				dict[currentSubObjKey][currentSubSubObjKey] = {};
			} else if (currentSubSubObjKey && rawLine.startsWith('        ')) {
				dict[currentSubObjKey][currentSubSubObjKey][key] = val;
			} else {
				currentSubSubObjKey = null;
				dict[currentSubObjKey][key] = val;
			}
		}
	}

	return mapDictToProxy(dict);
}

function parseInlineDict(inner) {
	const dict = {};
	const parts = [];
	let current = '';
	let depthBrace = 0;
	let depthBracket = 0;
	let inSingle = false;
	let inDouble = false;

	for (let i = 0; i < inner.length; i++) {
		const ch = inner[i];
		if (ch === "'" && !inDouble) {
			inSingle = !inSingle;
			current += ch;
		} else if (ch === '"' && !inSingle) {
			inDouble = !inDouble;
			current += ch;
		} else if (!inSingle && !inDouble) {
			if (ch === '{') depthBrace++;
			else if (ch === '}') depthBrace--;
			else if (ch === '[') depthBracket++;
			else if (ch === ']') depthBracket--;

			if (ch === ',' && depthBrace === 0 && depthBracket === 0) {
				if (current.trim()) parts.push(current.trim());
				current = '';
				continue;
			}
			current += ch;
		} else {
			current += ch;
		}
	}
	if (current.trim()) parts.push(current.trim());

	for (const part of parts) {
		const colonIdx = part.indexOf(':');
		if (colonIdx === -1) continue;
		const k = part.slice(0, colonIdx).trim();
		if (!isSafeConfigKey(k)) continue;
		let v = part.slice(colonIdx + 1).trim();
		if (v.startsWith('{') && v.endsWith('}')) {
			dict[k] = parseInlineDict(v.slice(1, -1));
		} else {
			if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
				v = parseYamlValue(v);
			}
			dict[k] = v;
		}
	}
	return dict;
}

function parseInlineClashProxy(line) {
	return mapDictToProxy(parseInlineDict(line.slice(1, -1)));
}

function mapDictToProxy(dict) {
	if (!dict || typeof dict.server !== 'string' || !dict.server || typeof dict.type !== 'string') return null;
	const type = dict.type.toLowerCase();
	const port = parseInt(dict.port, 10);
	if (!(port > 0 && port <= 65535)) return null;
	const name = String(dict.name || `${dict.server}:${port}`);

	const proxy = {
		name,
		type,
		server: dict.server,
		port
	};
	if (type === 'masque') {
		proxy.port = Number(dict.port);
		return readMasqueOptions(proxy, dict);
	}

	if (dict.udp !== undefined) {
		proxy.udp = dict.udp === true || dict.udp === 'true';
	}
	if (dict.tls !== undefined) {
		proxy.tls = dict.tls === true || dict.tls === 'true';
	}
	if (dict.sni || dict.servername) {
		proxy.sni = dict.sni || dict.servername;
	}
	if (dict['skip-cert-verify'] !== undefined) {
		proxy.skipCertVerify = dict['skip-cert-verify'] === true || dict['skip-cert-verify'] === 'true';
	}
	if (dict['client-fingerprint']) {
		proxy.clientFingerprint = dict['client-fingerprint'];
	}
	if (dict.alpn !== undefined) {
		const alpn = parseAlpnValue(dict.alpn);
		if (alpn.length > 0) proxy.alpn = alpn;
	}
	if (dict.network) {
		proxy.network = dict.network;
	}

	if (type === 'vmess') {
		proxy.uuid = dict.uuid;
		if (dict.alterId !== undefined) proxy.alterId = parseInt(dict.alterId, 10);
		proxy.cipher = dict.cipher || 'auto';
	} else if (type === 'vless') {
		proxy.uuid = dict.uuid;
		if (dict.flow) proxy.flow = dict.flow;
		if (dict['reality-opts']) {
			proxy.realityOpts = {
				publicKey: dict['reality-opts']['public-key'] || dict['reality-opts'].publicKey,
				shortId: dict['reality-opts']['short-id'] || dict['reality-opts'].shortId,
				spiderX: dict['reality-opts']['spider-x'] || dict['reality-opts'].spiderX
			};
		}
	} else if (type === 'trojan') {
		proxy.password = dict.password;
	} else if (type === 'ss') {
		proxy.cipher = dict.cipher;
		proxy.password = dict.password;
		proxy.plugin = dict.plugin;
		proxy.pluginOpts = dict['plugin-opts'];
	} else if (type === 'ssr') {
		proxy.cipher = dict.cipher;
		proxy.password = dict.password;
		proxy.protocol = dict.protocol;
		proxy.protocolParam = dict['protocol-param'];
		proxy.obfs = dict.obfs;
		proxy.obfsParam = dict['obfs-param'];
	} else if (type === 'hysteria2') {
		proxy.password = dict.password;
		if (dict.ports) {
			const ports = String(dict.ports).replace(/\s+/g, '');
			if (/^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/.test(ports)) proxy.ports = ports;
		}
		proxy.obfs = dict.obfs;
		proxy.obfsPassword = dict['obfs-password'];
	} else if (type === 'tuic') {
		proxy.uuid = dict.uuid;
		proxy.password = dict.password;
		if (dict['congestion-controller']) proxy.congestionController = dict['congestion-controller'];
		if (dict['udp-relay-mode']) proxy.udpRelayMode = dict['udp-relay-mode'];
	} else return null;

	if (dict['ws-opts']) {
		proxy.wsOpts = {
			path: dict['ws-opts'].path,
			headers: dict['ws-opts'].headers
		};
	}
	if (dict['grpc-opts']) {
		proxy.grpcOpts = {
			serviceName: dict['grpc-opts']['grpc-service-name'] || dict['grpc-opts'].serviceName
		};
	}

	return proxy;
}

// ==========================================
// 4. SUBCONFIG (INI 规则文件) 解析与缓存
// ==========================================

export function parseSubConfig(iniText) {
	if (!iniText) return null;
	const lines = iniText.split(/\r?\n/);
	const rulesets = [];
	const directRules = [];
	const ruleOrder = []; // 远程规则按下标引用，内联规则保留原文。
	const customGroups = [];

	for (let line of lines) {
		line = line.trim();
		if (!line || line.startsWith('#') || line.startsWith(';')) continue;

		if (line.toLowerCase().startsWith('ruleset=')) {
			const val = line.slice(8).trim();
			const parts = val.split(',');
			if (parts.length >= 2) {
				const group = parts[0].trim();
				const target = parts[1].trim();
				if (!group || !target) continue;

				// 1. 如果以 [] 开头，是 subconverter 的内置直连规则，不是远程 rule-provider URL
				if (target.startsWith('[]')) {
					const ruleType = target.slice(2).trim();
					if (['FINAL', 'MATCH'].includes(ruleType.toUpperCase())) {
						directRules.push(`MATCH,${group}`);
					} else if (ruleType.toUpperCase() === 'GEOIP') {
						const param = parts[2] ? parts[2].trim() : 'CN';
						directRules.push(`GEOIP,${param},${group},no-resolve`);
					} else {
						const restParams = parts.slice(2).map(p => p.trim()).join(',');
						directRules.push(`${ruleType}${restParams ? ',' + restParams : ''},${group}`);
					}
				} else {
					// 2. 检查是否包含 http:// 或 https:// 远程规则集 URL (支持 clash-classic: 等前缀)
					const httpMatch = target.match(/https?:\/\/.+/i);
					if (httpMatch) {
						const rawUrl = httpMatch[0].trim();
						const prefix = target.slice(0, httpMatch.index).replace(/:$/, '').trim().toLowerCase();
						let behavior = 'classical';
						if (prefix.includes('domain')) behavior = 'domain';
						else if (prefix.includes('ipcidr')) behavior = 'ipcidr';
						else if (prefix.includes('classic')) behavior = 'classical';

						const interval = parseInt(parts[2] || '86400', 10);
						rulesets.push({ group, url: rawUrl, interval, behavior });
						ruleOrder.push(rulesets.length - 1);
						continue;
					} else {
						// 3. 直接规则定义，如 ruleset=Group,DOMAIN-SUFFIX,example.com
						const rest = parts.slice(1).map(p => p.trim()).join(',');
						directRules.push(`${rest},${group}`);
					}
				}
				ruleOrder.push(directRules[directRules.length - 1]);
			}
		} else if (line.toLowerCase().startsWith('custom_proxy_group=')) {
			const val = line.slice(19).trim();
			customGroups.push(val);
		}
	}

	return { rulesets, directRules, customGroups, ruleOrder };
}

// ==========================================
// 4.1 GitHub 规则集多源容灾与边缘中继系统
// ==========================================

export function normalizeTargetUrl(url) {
	if (!url) return '';
	let clean = url.trim();
	const mirrorPrefixes = [
		'https://gh-proxy.com/',
		'http://gh-proxy.com/',
		'https://ghfast.top/',
		'http://ghfast.top/',
		'https://ghproxy.net/',
		'http://ghproxy.net/',
		'https://ghproxy.com/',
		'http://ghproxy.com/',
		'https://raw.gitmirror.com/'
	];
	for (const p of mirrorPrefixes) {
		if (clean.startsWith(p)) {
			let rest = clean.slice(p.length);
			if (p === 'https://raw.gitmirror.com/' && !rest.startsWith('http')) {
				rest = `https://raw.githubusercontent.com/${rest}`;
			}
			clean = rest;
			break;
		}
	}
	return clean;
}

export function getFailoverUrls(targetUrl, customMirror = '') {
	const cleanUrl = normalizeTargetUrl(targetUrl);
	const urls = [];

	// 1. 直连源站 (Cloudflare 全球骨干网络可极速直连 GitHub)
	urls.push(cleanUrl);

	// 2. 自定义镜像（若指定了非 worker / 非 direct 的 http(s) 前缀）
	if (customMirror && customMirror.startsWith('http')) {
		let prefix = customMirror.trim();
		if (!prefix.endsWith('/')) prefix += '/';
		const customUrl = `${prefix}${cleanUrl}`;
		if (!urls.includes(customUrl)) {
			urls.push(customUrl);
		}
	}

	const isGithub = cleanUrl.startsWith('https://raw.githubusercontent.com/') ||
		cleanUrl.startsWith('http://raw.githubusercontent.com/') ||
		(cleanUrl.startsWith('https://github.com/') && cleanUrl.includes('/raw/'));

	if (isGithub) {
		// 3. 权威高可用公共镜像容灾池（依稳定性排序）
		const stableMirrors = [
			'https://gh-proxy.com/',
			'https://ghfast.top/',
			'https://ghproxy.net/'
		];
		for (const m of stableMirrors) {
			const u = `${m}${cleanUrl}`;
			if (!urls.includes(u)) urls.push(u);
		}

		// 4. raw.gitmirror.com 域名替换镜像
		if (cleanUrl.includes('raw.githubusercontent.com')) {
			const gitMirrorUrl = cleanUrl.replace('raw.githubusercontent.com', 'raw.gitmirror.com');
			if (!urls.includes(gitMirrorUrl)) urls.push(gitMirrorUrl);
		}
	}

	return urls;
}

// 规则文件内容处理与格式适配
export function cleanTextRuleList(rawText) {
	if (!rawText) return '';
	const lines = rawText.split(/\r?\n/);
	const cleaned = [];
	for (let line of lines) {
		line = line.trim();
		if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) {
			continue;
		}
		if (line.startsWith('-')) {
			line = line.slice(1).trim();
		}
		if ((line.startsWith("'") && line.endsWith("'")) || (line.startsWith('"') && line.endsWith('"'))) {
			line = line.slice(1, -1).trim();
		}
		const commentIdx = line.indexOf(' #');
		if (commentIdx !== -1) {
			line = line.slice(0, commentIdx).trim();
		}
		if (line.length > 0) {
			cleaned.push(line);
		}
	}
	return cleaned.join('\n') + '\n';
}

export function isYamlRulePayload(text) {
	if (!text) return false;
	return /^payload\s*:/m.test(text);
}

export function convertRuleListToYaml(rawText) {
	if (!rawText) return 'payload:\n';
	if (isYamlRulePayload(rawText)) {
		return rawText;
	}

	const lines = rawText.split(/\r?\n/);
	const validRules = [];

	for (let line of lines) {
		line = line.trim();
		if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) {
			continue;
		}
		if (line.startsWith('-')) {
			line = line.slice(1).trim();
		}
		if ((line.startsWith("'") && line.endsWith("'")) || (line.startsWith('"') && line.endsWith('"'))) {
			line = line.slice(1, -1).trim();
		}
		const commentIdx = line.indexOf(' #');
		if (commentIdx !== -1) {
			line = line.slice(0, commentIdx).trim();
		}
		if (line.length > 0) {
			validRules.push(`  - ${JSON.stringify(line)}`);
		}
	}

	return `payload:\n${validRules.join('\n')}\n`;
}

export function getRequestHeadersForUrl(url) {
	const headers = {
		'User-Agent': 'Mozilla/5.0 (compatible; Clash/Mihomo; CF-Workers-SUB)'
	};
	if (url && url.toLowerCase().includes('kelee.one')) {
		headers['User-Agent'] = 'Loon/991 CFNetwork/3896.100.1.1.1 Darwin/27.0.0';
	}
	return headers;
}

function looksLikeHtml(text) {
	return /^\s*(?:<!doctype\s+html|<(?:html|head|body|title|script|div|h1)\b)/im.test(text);
}

function validRuleList(text) {
	if (/^payload\s*:\s*\[.+\]/m.test(text)) return true;
	const lines = text.split(/\r?\n/);
	return lines.some(line => {
		const rule = line.trim().replace(/^-\s+/, '').replace(/^['"]|['"]$/g, '');
		if (!rule || /^(?:#|;|\/\/|payload\s*:)/.test(rule)) return false;
		return /^[A-Z][A-Z0-9-]*\s*,.+/i.test(rule) ||
			/^(?:[+*.\w-]+\.[\w-]+|[0-9a-f]*:[0-9a-f:]+)(?:\/\d+)?(?:\s+#.*)?$/i.test(rule);
	});
}

async function fetchTextWithTimeout(url, timeoutMs) {
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const response = await fetch(url, { signal: controller.signal, headers: getRequestHeadersForUrl(url) });
		if (!response.ok) {
			await response.body?.cancel();
			return '';
		}
		const text = await response.text();
		return looksLikeHtml(text) || /text\/html/i.test(response.headers?.get('Content-Type') || '') ? '' : text;
	} finally {
		clearTimeout(timeout);
	}
}

export async function handleRuleProxyRequest(request, targetUrl, env = {}) {
	const cleanUrl = normalizeTargetUrl(targetUrl);
	if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
		return new Response("Invalid target URL protocol", { status: 400 });
	}

	const reqUrl = new URL(request.url);
	let targetFormat = reqUrl.searchParams.get('format');
	if (!targetFormat) {
		const urlPath = cleanUrl.split('?')[0].toLowerCase();
		targetFormat = (urlPath.endsWith('.list') || urlPath.endsWith('.txt')) ? 'text' : 'yaml';
	}

	const now = Date.now();
	const cacheId = `${targetFormat}:${cleanUrl}`;
	// 新版只复用经过内容检查的缓存，避免旧版缓存的错误页面继续生效。
	const cacheKey = new Request(`${cleanUrl}${cleanUrl.includes('?') ? '&' : '?'}cf_fmt=${targetFormat}&cf_rules_v=2`, { method: 'GET' });

	const reqCacheControl = (request.headers && request.headers.get('cache-control')) || '';
	const reqPragma = (request.headers && request.headers.get('pragma')) || '';
	const isForceRefresh = reqUrl.searchParams.has('flush') ||
		reqUrl.searchParams.has('refresh') ||
		reqUrl.searchParams.has('nocache') ||
		reqCacheControl.includes('no-cache') ||
		reqPragma.includes('no-cache');

	let cache = null;
	try {
		if (typeof caches !== 'undefined' && caches.default) {
			cache = caches.default;
		}
	} catch (e) {
		console.warn('Edge cache init error:', e);
	}

	if (isForceRefresh) {
		ruleMemoryCache.delete(cacheId);
		if (cache) {
			try {
				await cache.delete(cacheKey);
			} catch (_) {}
		}
	} else {
		// 1. 优先检查内存缓存
		const memCached = ruleMemoryCache.get(cacheId);
		if (memCached && (now - memCached.time < 86400000)) {
			const headers = new Headers();
			headers.set('Content-Type', targetFormat === 'text' ? 'text/plain; charset=utf-8' : 'text/yaml; charset=utf-8');
			headers.set('Cache-Control', 'public, max-age=86400');
			headers.set('Access-Control-Allow-Origin', '*');
			headers.set('X-Cache-Status', 'HIT-MEMORY');
			return new Response(memCached.text, { status: 200, headers });
		}

		// 2. Cloudflare Edge 边缘缓存 (caches.default)
		if (cache) {
			try {
				const cachedResponse = await cache.match(cacheKey);
				if (cachedResponse) {
					return cachedResponse;
				}
			} catch (e) {
				console.warn('Edge cache match error:', e);
			}
		}
	}

	// 3. 多源容灾候选池依次遍历，单点镜像失效自动无缝回退
	const candidates = getFailoverUrls(cleanUrl);
	for (const cand of candidates) {
		try {
			const fetchUrl = isForceRefresh
				? `${cand}${cand.includes('?') ? '&' : '?'}_t=${now}`
				: cand;
			const rawBody = await fetchTextWithTimeout(fetchUrl, 4000);
			if (rawBody && validRuleList(rawBody)) {
				// 依据目标格式对规则内容进行规范化适配
				const processedText = targetFormat === 'text'
					? cleanTextRuleList(rawBody)
					: convertRuleListToYaml(rawBody);

				// 写入内存缓存 (控制缓存上限防止内存膨胀)
				setCacheWithLimit(ruleMemoryCache, cacheId, { text: processedText, time: now }, MAX_CACHE_ENTRIES);

				const headers = new Headers();
				headers.set('Content-Type', targetFormat === 'text' ? 'text/plain; charset=utf-8' : 'text/yaml; charset=utf-8');
				headers.set('Cache-Control', 'public, max-age=86400');
				headers.set('Access-Control-Allow-Origin', '*');
				headers.set('X-Relay-Source', cand);
				headers.set('X-Rule-Format', targetFormat);
				headers.set('X-Cache-Status', isForceRefresh ? 'REFRESHED' : 'MISS');

				const response = new Response(processedText, { status: 200, headers });
				if (cache) {
					try {
						await cache.put(cacheKey, response.clone());
					} catch (cacheErr) {
						console.warn('Edge cache put error:', cacheErr);
					}
				}
				return response;
			}
		} catch (err) {
			console.warn(`Fetch candidate ${cand} failed: ${err.message}`);
		}
	}

	return new Response(`Error: Failed to fetch rule provider from all mirror sources.\nTarget: ${cleanUrl}`, {
		status: 502,
		headers: { 'Content-Type': 'text/plain; charset=utf-8' }
	});
}

export function applyGhProxy(url, ghProxy = 'worker', workerRuleBase = '', format = '') {
	if (!url) return url;
	const cleanUrl = normalizeTargetUrl(url);

	const isKelee = cleanUrl.toLowerCase().includes('kelee.one');
	// 对于 kelee.one 等需要伪装专用 User-Agent (Loon) 的特殊源，只要有 workerRuleBase 就必须经由 Worker 中继代理
	if (isKelee && workerRuleBase) {
		const sep = workerRuleBase.includes('?') ? '&' : '?';
		let res = `${workerRuleBase}${sep}url=${encodeURIComponent(cleanUrl)}`;
		if (format) res += `&format=${format}`;
		return res;
	}

	// 直连或关闭加速
	if (!ghProxy || ghProxy === 'direct' || ghProxy === 'false' || ghProxy === 'none' || ghProxy === 'off') {
		return cleanUrl;
	}

	const isGithub = cleanUrl.startsWith('https://raw.githubusercontent.com/') ||
		cleanUrl.startsWith('http://raw.githubusercontent.com/') ||
		(cleanUrl.startsWith('https://github.com/') && cleanUrl.includes('/raw/'));

	if (!isGithub) {
		return cleanUrl;
	}

	// Worker 边缘中继模式 (默认推荐，永不因第三方镜像单点故障断联)
	if (ghProxy === 'worker' || ghProxy === 'relay' || ghProxy === 'edge') {
		if (workerRuleBase) {
			const sep = workerRuleBase.includes('?') ? '&' : '?';
			let res = `${workerRuleBase}${sep}url=${encodeURIComponent(cleanUrl)}`;
			if (format) res += `&format=${format}`;
			return res;
		}
		// 无 workerRuleBase 上下文时回退至公共高可用镜像
		return `https://gh-proxy.com/${cleanUrl}`;
	}

	// 第三方镜像前缀模式 (如 https://gh-proxy.com/ 或 https://ghproxy.net/)
	let prefix = ghProxy.trim();
	if (!prefix.endsWith('/')) prefix += '/';
	return `${prefix}${cleanUrl}`;
}

export async function loadSubConfig(url, ghProxy = 'worker') {
	if (!url || !url.trim()) return null;
	const cleanSource = url.trim();
	const isHttpSource = cleanSource.startsWith('http://') || cleanSource.startsWith('https://');

	// 如果直接是 INI 规则文本（包含换行，或者包含 [custom] / ruleset= 等特征）
	if (!isHttpSource && (cleanSource.includes('\n') || cleanSource.includes('[custom]') || cleanSource.includes('ruleset='))) {
		try {
			return parseSubConfig(cleanSource);
		} catch (e) {
			console.warn('Failed to parse inline subConfig:', e);
			return null;
		}
	}

	const now = Date.now();
	const cached = subConfigCache.get(cleanSource);
	if (cached && (now - cached.time < 600000)) {
		return cached.parsed;
	}

	if (isHttpSource) {
		// 使用多源容灾池拉取规则配置文件 (即使单一镜像宕机也能从容流转)
		const candidates = getFailoverUrls(cleanSource, ghProxy && ghProxy.startsWith('http') ? ghProxy : '');
		for (const cand of candidates) {
			try {
				const text = await fetchTextWithTimeout(cand, 3500);
				if (text && text.trim().length > 0) {
					const parsed = parseSubConfig(text);
					if (!parsed.rulesets.length && !parsed.directRules.length && !parsed.customGroups.length) continue;
					setCacheWithLimit(subConfigCache, cleanSource, { parsed, time: now }, MAX_CACHE_ENTRIES);
					return parsed;
				}
			} catch (e) {
				console.warn(`Fetch subConfig candidate ${cand} failed:`, e.message);
			}
		}
	}

	return cached ? cached.parsed : null;
}

const REGION_PATTERNS = {
	'香港': /港|hk|hongkong|hong kong|🇭🇰/i,
	'台湾': /台|tw|taiwan|新北|台北|台灣|🇹🇼/i,
	'新加坡': /新|sg|singapore|狮城|🇸🇬/i,
	'日本': /日|jp|japan|东京|大阪|埼玉|深日|沪日|🇯🇵/i,
	'美国': /美|us|united states|america|硅谷|洛杉矶|纽约|波特兰|西雅图|达拉斯|圣何塞|🇺🇸/i,
	'德国': /德|de|germany|法兰克福|柏林|🇩🇪/i,
	'英国': /英|uk|gb|britain|united kingdom|伦敦|🇬🇧/i,
	'韩国': /韩|kr|korea|kor|首尔|春川|🇰🇷/i,
	'加拿大': /加|ca|canada|🇨🇦/i,
	'澳大利亚': /澳|au|australia|悉尼|🇦🇺/i,
	'法国': /法|fr|france|巴黎|🇫🇷/i,
};

const REGION_CODE_PATTERNS = [
	['HK', /香港|港|hong\s*kong|🇭🇰|(^|[^a-z])hk([^a-z]|$)/i],
	['TW', /台湾|台灣|台北|新北|taiwan|taipei|🇹🇼|(^|[^a-z])tw([^a-z]|$)/i],
	['SG', /新加坡|狮城|singapore|🇸🇬|(^|[^a-z])sg([^a-z]|$)/i],
	['JP', /日本|东京|大阪|埼玉|japan|tokyo|osaka|🇯🇵|(^|[^a-z])jp([^a-z]|$)/i],
	['US', /美国|洛杉矶|硅谷|纽约|波特兰|西雅图|达拉斯|圣何塞|united\s+states|america|usa|🇺🇸|(^|[^a-z])us([^a-z]|$)/i],
	['DE', /德国|法兰克福|柏林|germany|frankfurt|berlin|🇩🇪|(^|[^a-z])de([^a-z]|$)/i],
	['UK', /英国|伦敦|britain|united\s+kingdom|🇬🇧|(^|[^a-z])(uk|gb)([^a-z]|$)/i],
	['KR', /韩国|首尔|春川|korea|seoul|🇰🇷|(^|[^a-z])kr([^a-z]|$)/i],
	['CA', /加拿大|多伦多|温哥华|canada|toronto|vancouver|🇨🇦|(^|[^a-z])ca([^a-z]|$)/i],
	['AU', /澳大利亚|悉尼|墨尔本|australia|sydney|melbourne|🇦🇺|(^|[^a-z])au([^a-z]|$)/i],
	['FR', /法国|巴黎|france|paris|🇫🇷|(^|[^a-z])fr([^a-z]|$)/i],
];

function getNodeRegionCode(nodeName) {
	for (const [code, pattern] of REGION_CODE_PATTERNS) {
		if (pattern.test(nodeName)) return code;
	}
	return '';
}

function matchNodesByRegion(nodes, groupName) {
	let pattern = null;
	for (const [reg, regExp] of Object.entries(REGION_PATTERNS)) {
		if (groupName.includes(reg)) {
			pattern = regExp;
			break;
		}
	}
	if (!pattern) return [];
	return nodes.filter(n => pattern.test(n.name));
}

export function matchRegex(patternStr, targetStr) {
	try {
		let pattern = patternStr;
		let flags = '';
		if (pattern.startsWith('(?i)')) {
			pattern = pattern.slice(4);
			flags = 'i';
		}
		const re = new RegExp(pattern, flags);
		return re.test(targetStr);
	} catch {
		return false;
	}
}

export function parseCustomProxyGroup(rawLine) {
	const parts = rawLine.split('`').map(s => s.trim()).filter(Boolean);
	if (parts.length < 2) return null;

	const name = parts[0];
	const type = parts[1].toLowerCase();
	const rules = [];
	let url = 'http://www.gstatic.com/generate_204';
	let interval = 300;
	let tolerance = 50;

	for (let i = 2; i < parts.length; i++) {
		const part = parts[i];
		if (part.startsWith('http://') || part.startsWith('https://')) {
			url = part;
		} else if (/^\d+(?:,\s*,\s*\d+)?$/.test(part)) {
			const numParts = part.split(',').map(s => s.trim()).filter(Boolean);
			if (numParts.length >= 1) interval = parseInt(numParts[0], 10) || 300;
			if (numParts.length >= 2) tolerance = parseInt(numParts[1], 10) || 50;
		} else {
			rules.push(part);
		}
	}

	return { name, type, rules, url, interval, tolerance };
}

export function breakCycles(groups) {
	const groupMap = new Map(groups.map(g => [g.name, g]));
	const groupNames = new Set(groupMap.keys());

	function canReach(start, target, visited = new Set()) {
		if (start === target) return true;
		visited.add(start);
		const g = groupMap.get(start);
		if (!g) return false;
		for (const p of g.proxies || []) {
			if (groupNames.has(p) && !visited.has(p)) {
				if (canReach(p, target, visited)) return true;
			}
		}
		return false;
	}

	for (const g of groups) {
		const safeProxies = [];
		for (const p of g.proxies || []) {
			if (groupNames.has(p)) {
				if (canReach(p, g.name)) {
					// 环路阻断：跳过该策略，避免产生相互嵌套造成的 loop is detected in ProxyGroup
					continue;
				}
			}
			safeProxies.push(p);
		}
		if (safeProxies.length === 0) {
			safeProxies.push('DIRECT');
		}
		g.proxies = safeProxies;
	}
}

export function formatProxyGroupYaml(g) {
	let str = `  - name: ${JSON.stringify(g.name)}\n    type: ${g.type}\n`;
	if (g.type === 'url-test' || g.type === 'fallback' || g.type === 'load-balance') {
		str += `    url: ${g.url || 'http://www.gstatic.com/generate_204'}\n`;
		str += `    interval: ${g.interval || 300}\n`;
		if (g.type === 'url-test' && g.tolerance !== undefined) {
			str += `    tolerance: ${g.tolerance}\n`;
		}
	}
	str += `    proxies:\n`;
	str += (g.proxies || []).map(p => `      - ${JSON.stringify(p)}`).join('\n');
	return str;
}

// ==========================================
// 5. 原生 Clash / Mihomo YAML 生成器 (严格按填写的节点参数，不赋多余默认值)
// ==========================================

function appendAlpnYaml(lines, alpn) {
	if (!Array.isArray(alpn) || alpn.length === 0) return;
	lines.push(`    alpn:`);
	for (const a of alpn) {
		const formatted = /^[a-zA-Z0-9._/+:-]+$/.test(a) ? a : JSON.stringify(a);
		lines.push(`      - ${formatted}`);
	}
}

export function proxyToClashYaml(p) {
	const lines = [];
	lines.push(`  - name: ${JSON.stringify(p.name)}`);
	lines.push(`    type: ${p.type}`);
	lines.push(`    server: ${JSON.stringify(p.server)}`);
	lines.push(`    port: ${p.port}`);
	if (p.dialerProxy) lines.push(`    dialer-proxy: ${JSON.stringify(p.dialerProxy)}`);

	// udp 属性：仅在节点显式指定或默认支持时生成，支持按节点配置设置
	if (p.udp !== undefined) {
		lines.push(`    udp: ${p.udp}`);
	}

	if (p.type === 'masque') {
		const options = masqueOptionsToClash(p);
		// 这两个通用字段已由上面的公共逻辑输出。
		delete options.udp;
		delete options['dialer-proxy'];
		const yaml = dumpYaml(options, 4).trimEnd();
		if (yaml) lines.push(yaml);
	} else if (p.type === 'vmess') {
		lines.push(`    uuid: ${JSON.stringify(p.uuid)}`);
		if (p.alterId !== undefined) lines.push(`    alterId: ${p.alterId}`);
		lines.push(`    cipher: ${p.cipher || 'auto'}`);
		if (p.tls) {
			lines.push(`    tls: true`);
			if (p.sni) lines.push(`    servername: ${JSON.stringify(p.sni)}`);
			if (p.clientFingerprint) lines.push(`    client-fingerprint: ${p.clientFingerprint}`);
		}
		appendAlpnYaml(lines, p.alpn);
		if (p.skipCertVerify) lines.push(`    skip-cert-verify: true`);
		if (p.network && p.network !== 'tcp') {
			lines.push(`    network: ${p.network}`);
			if (p.network === 'ws' && p.wsOpts) {
				lines.push(`    ws-opts:`);
				if (p.wsOpts.path) lines.push(`      path: ${JSON.stringify(p.wsOpts.path)}`);
				if (p.wsOpts.headers && Object.keys(p.wsOpts.headers).length > 0) {
					lines.push(`      headers:`);
					for (const [k, v] of Object.entries(p.wsOpts.headers)) {
						if (v) lines.push(`        ${k}: ${JSON.stringify(v)}`);
					}
				}
			} else if (p.network === 'grpc' && p.grpcOpts && p.grpcOpts.serviceName) {
				lines.push(`    grpc-opts:`);
				lines.push(`      grpc-service-name: ${JSON.stringify(p.grpcOpts.serviceName)}`);
			}
		}
	} else if (p.type === 'vless') {
		lines.push(`    uuid: ${JSON.stringify(p.uuid)}`);
		if (p.tls) {
			lines.push(`    tls: true`);
			if (p.sni) lines.push(`    servername: ${JSON.stringify(p.sni)}`);
			if (p.clientFingerprint) lines.push(`    client-fingerprint: ${p.clientFingerprint}`);
			if (p.realityOpts && p.realityOpts.publicKey) {
				lines.push(`    reality-opts:`);
				lines.push(`      public-key: ${JSON.stringify(p.realityOpts.publicKey)}`);
				if (p.realityOpts.shortId) lines.push(`      short-id: ${JSON.stringify(p.realityOpts.shortId)}`);
				if (p.realityOpts.spiderX) lines.push(`      spider-x: ${JSON.stringify(p.realityOpts.spiderX)}`);
			}
		}
		appendAlpnYaml(lines, p.alpn);
		if (p.flow) lines.push(`    flow: ${p.flow}`);
		if (p.skipCertVerify) lines.push(`    skip-cert-verify: true`);
		if (p.network && p.network !== 'tcp') {
			lines.push(`    network: ${p.network}`);
			if (p.network === 'ws' && p.wsOpts) {
				lines.push(`    ws-opts:`);
				if (p.wsOpts.path) lines.push(`      path: ${JSON.stringify(p.wsOpts.path)}`);
				if (p.wsOpts.headers && Object.keys(p.wsOpts.headers).length > 0) {
					lines.push(`      headers:`);
					for (const [k, v] of Object.entries(p.wsOpts.headers)) {
						if (v) lines.push(`        ${k}: ${JSON.stringify(v)}`);
					}
				}
			} else if (p.network === 'grpc' && p.grpcOpts && p.grpcOpts.serviceName) {
				lines.push(`    grpc-opts:`);
				lines.push(`      grpc-service-name: ${JSON.stringify(p.grpcOpts.serviceName)}`);
			}
		}
	} else if (p.type === 'trojan') {
		lines.push(`    password: ${JSON.stringify(p.password)}`);
		if (p.sni) lines.push(`    sni: ${JSON.stringify(p.sni)}`);
		if (p.clientFingerprint) lines.push(`    client-fingerprint: ${p.clientFingerprint}`);
		appendAlpnYaml(lines, p.alpn);
		if (p.skipCertVerify) lines.push(`    skip-cert-verify: true`);
		if (p.network && p.network !== 'tcp') {
			lines.push(`    network: ${p.network}`);
			if (p.network === 'ws' && p.wsOpts) {
				lines.push(`    ws-opts:`);
				if (p.wsOpts.path) lines.push(`      path: ${JSON.stringify(p.wsOpts.path)}`);
				if (p.wsOpts.headers && Object.keys(p.wsOpts.headers).length > 0) {
					lines.push(`      headers:`);
					for (const [k, v] of Object.entries(p.wsOpts.headers)) {
						if (v) lines.push(`        ${k}: ${JSON.stringify(v)}`);
					}
				}
			} else if (p.network === 'grpc' && p.grpcOpts && p.grpcOpts.serviceName) {
				lines.push(`    grpc-opts:`);
				lines.push(`      grpc-service-name: ${JSON.stringify(p.grpcOpts.serviceName)}`);
			}
		}
	} else if (p.type === 'ss') {
		lines.push(`    cipher: ${p.cipher}`);
		lines.push(`    password: ${JSON.stringify(p.password)}`);
		if (p.plugin) {
			lines.push(`    plugin: ${p.plugin}`);
			if (p.pluginOpts && Object.keys(p.pluginOpts).length > 0) {
				lines.push(`    plugin-opts:`);
				for (const [k, v] of Object.entries(p.pluginOpts)) {
					lines.push(`      ${k}: ${JSON.stringify(v)}`);
				}
			}
		}
	} else if (p.type === 'ssr') {
		lines.push(`    cipher: ${p.cipher}`);
		lines.push(`    password: ${JSON.stringify(p.password)}`);
		lines.push(`    protocol: ${p.protocol}`);
		if (p.protocolParam) lines.push(`    protocol-param: ${JSON.stringify(p.protocolParam)}`);
		lines.push(`    obfs: ${p.obfs}`);
		if (p.obfsParam) lines.push(`    obfs-param: ${JSON.stringify(p.obfsParam)}`);
	} else if (p.type === 'hysteria2') {
		lines.push(`    password: ${JSON.stringify(p.password)}`);
		if (p.sni) lines.push(`    sni: ${JSON.stringify(p.sni)}`);
		appendAlpnYaml(lines, p.alpn);
		if (p.skipCertVerify) lines.push(`    skip-cert-verify: true`);
		if (p.ports) lines.push(`    ports: ${JSON.stringify(p.ports)}`);
		if (p.obfs) {
			lines.push(`    obfs: ${p.obfs}`);
			if (p.obfsPassword) lines.push(`    obfs-password: ${JSON.stringify(p.obfsPassword)}`);
		}
	} else if (p.type === 'tuic') {
		lines.push(`    uuid: ${JSON.stringify(p.uuid)}`);
		lines.push(`    password: ${JSON.stringify(p.password)}`);
		if (p.sni) lines.push(`    sni: ${JSON.stringify(p.sni)}`);
		appendAlpnYaml(lines, p.alpn);
		if (p.skipCertVerify) lines.push(`    skip-cert-verify: true`);
		if (p.congestionController) lines.push(`    congestion-controller: ${p.congestionController}`);
		if (p.udpRelayMode) lines.push(`    udp-relay-mode: ${p.udpRelayMode}`);
	}

	return lines.join('\n');
}

export function extractRuleProviderName(url, idx, seenNames) {
	try {
		const clean = url.split('?')[0].split('#')[0];
		const slashIdx = clean.lastIndexOf('/');
		let filename = slashIdx !== -1 ? clean.slice(slashIdx + 1) : clean;
		// 移除常见规则文件扩展名 (.list, .yaml, .yml, .txt, .conf, .json)
		filename = filename.replace(/\.(list|yaml|yml|txt|conf|json)$/i, '');
		// 替换非安全字符（保留字母、数字、中划线、下划线及中文常用字符）
		filename = filename.replace(/[^\w\-\u4e00-\u9fa5]/g, '_').trim();
		if (!filename) filename = `ruleset_${idx}`;

		// 冲突去重
		let baseName = filename;
		let count = 1;
		while (seenNames.has(filename)) {
			count++;
			filename = `${baseName}_${count}`;
		}
		seenNames.add(filename);
		return filename;
	} catch {
		let fallback = `ruleset_${idx}`;
		seenNames.add(fallback);
		return fallback;
	}
}

export function generateClashConfig(nodes, subName = 'CF-Workers-SUB', subConfigParsed = null, ghProxy = 'worker', workerRuleBase = '') {
	const builtins = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);
	const parsedCustom = (subConfigParsed?.customGroups || []).map(parseCustomProxyGroup)
		.filter(g => g?.name && !builtins.has(g.name));
	// Mihomo 的节点和策略组共用名称。仅在 Clash 输出中为冲突节点分配新名称。
	const reserved = new Set([...builtins, ...parsedCustom.map(g => g.name)]);
	if (!parsedCustom.length) {
		for (const name of ['节点选择', '♻️ 自动选择', '🔯 故障转移', '🐟 漏网之鱼']) reserved.add(name);
	}
	const occupied = new Set([...reserved, ...nodes.map(n => n.name)]);
	const renamed = new Map();
	for (const { name } of nodes) {
		if (!reserved.has(name)) continue;
		let count = 2;
		while (occupied.has(name + ' ' + count)) count++;
		const replacement = name + ' ' + count;
		renamed.set(name, replacement);
		occupied.add(replacement);
	}
	if (renamed.size) nodes = nodes.map(n => ({
		...n, name: renamed.get(n.name) ?? n.name, dialerProxy: renamed.get(n.dialerProxy) ?? n.dialerProxy
	}));
	const proxyNames = nodes.map(n => n.name);

	let yaml = `# ${subName} Clash / Mihomo Configuration
port: 7890
socks-port: 7891
allow-lan: true
mode: rule
log-level: info
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
    - https://doh.pub/dns-query
    - https://dns.alidns.com/dns-query
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxies:
`;

	if (nodes.length === 0) {
		yaml += `  # 暂无可用节点\n`;
	} else {
		yaml += nodes.map(proxyToClashYaml).join('\n') + '\n';
	}

	// 规则集解析
	const rulesets = subConfigParsed?.rulesets || [];
	const neededGroups = new Set();
	for (const r of rulesets) {
		if (r.group) neededGroups.add(r.group);
	}

	const directRules = subConfigParsed?.directRules || [];
	for (const dr of directRules) {
		const parts = dr.split(',');
		if (parts.length >= 2) {
			const grp = parts[parts.length - (parts[parts.length - 1] === 'no-resolve' ? 2 : 1)].trim();
			if (grp) neededGroups.add(grp);
		}
	}

	const builtGroups = [];
	for (const name of [...builtins, ...proxyNames]) neededGroups.delete(name);

	if (parsedCustom.length) {
		const existingNames = new Set();
		for (const cg of parsedCustom) {
			if (existingNames.has(cg.name)) continue;
			existingNames.add(cg.name);
			const proxies = [];
			for (const r of cg.rules) {
				if (r.startsWith('[]')) {
					const target = r.slice(2).trim();
					if (target) proxies.push(target);
				} else {
					const matched = nodes.filter(n => matchRegex(r, n.name)).map(n => n.name);
					proxies.push(...matched);
				}
			}

			if (proxies.length === 0) {
				if (cg.type === 'url-test' || cg.type === 'fallback') {
					if (proxyNames.length > 0) proxies.push(...proxyNames);
					else proxies.push('DIRECT');
				} else {
					proxies.push('DIRECT');
				}
			}

			builtGroups.push({
				name: cg.name,
				type: cg.type,
				url: cg.url,
				interval: cg.interval,
				tolerance: cg.tolerance,
				proxies: Array.from(new Set(proxies))
			});
		}

		// 补充在 ruleset 中出现但 custom_proxy_group 未定义的策略组
		const primary = existingNames.has('节点选择') ? '节点选择' : builtGroups[0]?.name;
		for (const g of neededGroups) {
			if (existingNames.has(g) || g === 'DIRECT' || g === 'REJECT') continue;
			const matchedNodes = matchNodesByRegion(nodes, g);
			const proxies = matchedNodes.length > 0
				? [...matchedNodes.map(n => n.name), primary, "DIRECT"]
				: [primary, "DIRECT", ...proxyNames];
			builtGroups.push({
				name: g,
				type: 'select',
				proxies: Array.from(new Set(proxies))
			});
			existingNames.add(g);
		}
	} else {
		// 默认策略组（严格单向 DAG 拓扑无环，杜绝策略组相互嵌套）
		const regionGroups = [];
		for (const g of neededGroups) {
			if (!reserved.has(g) && !['全球直连', '全球拦截', '应用净化', '漏网之鱼'].includes(g)) {
				regionGroups.push(g);
			}
		}

		// 1. 节点选择（绝不包含下游 regionGroups，防止形成相互循环引用）
		const mainSelectProxies = ["♻️ 自动选择", "🔯 故障转移", ...proxyNames, "DIRECT"];
		builtGroups.push({
			name: "节点选择",
			type: "select",
			proxies: Array.from(new Set(mainSelectProxies))
		});

		builtGroups.push({
			name: "♻️ 自动选择",
			type: "url-test",
			url: "http://www.gstatic.com/generate_204",
			interval: 300,
			tolerance: 50,
			proxies: proxyNames.length > 0 ? [...proxyNames] : ["DIRECT"]
		});

		builtGroups.push({
			name: "🔯 故障转移",
			type: "fallback",
			url: "http://www.gstatic.com/generate_204",
			interval: 300,
			proxies: proxyNames.length > 0 ? [...proxyNames] : ["DIRECT"]
		});

		for (const g of regionGroups) {
			const matchedNodes = matchNodesByRegion(nodes, g);
			const groupProxies = matchedNodes.length > 0
				? [...matchedNodes.map(n => n.name), "节点选择", "DIRECT"]
				: ["节点选择", "DIRECT", ...proxyNames];
			builtGroups.push({
				name: g,
				type: "select",
				proxies: Array.from(new Set(groupProxies))
			});
		}

		if (neededGroups.has('全球直连')) {
			builtGroups.push({
				name: "全球直连",
				type: "select",
				proxies: ["DIRECT", "节点选择"]
			});
		}

		if (neededGroups.has('全球拦截')) {
			builtGroups.push({
				name: "全球拦截",
				type: "select",
				proxies: ["REJECT", "DIRECT"]
			});
		}

		if (neededGroups.has('应用净化')) {
			builtGroups.push({
				name: "应用净化",
				type: "select",
				proxies: ["REJECT", "DIRECT"]
			});
		}

		const finalNames = ['漏网之鱼', '🐟 漏网之鱼'].filter(name => neededGroups.has(name));
		if (!finalNames.length) finalNames.push('🐟 漏网之鱼');
		for (const name of finalNames) builtGroups.push({ name, type: 'select', proxies: ['节点选择', 'DIRECT'] });
	}

	const realNodeNames = new Set(nodes.map(n => n.name));
	const groupMap = new Map(builtGroups.map(g => [g.name, g]));
	for (const g of builtGroups) {
		g.proxies = g.proxies.filter(name => builtins.has(name) || realNodeNames.has(name) || groupMap.has(name));
	}

	function hasRealProxies(groupName, visited = new Set()) {
		if (visited.has(groupName)) return false;
		visited.add(groupName);
		if (realNodeNames.has(groupName)) return true;
		if (groupName === 'DIRECT' || groupName === 'REJECT') return false;
		const g = groupMap.get(groupName);
		if (!g) return false;
		for (const p of g.proxies || []) {
			if (realNodeNames.has(p)) return true;
			if (p !== 'DIRECT' && p !== 'REJECT' && groupMap.has(p)) {
				if (hasRealProxies(p, visited)) return true;
			}
		}
		return false;
	}

	// 1. 过滤测速组（url-test / fallback / load-balance）中的空分组及 DIRECT/REJECT，避免测速偏向 DIRECT
	for (const g of builtGroups) {
		if (g.type === 'url-test' || g.type === 'fallback' || g.type === 'load-balance') {
			const validProxies = (g.proxies || []).filter(p => {
				if (p === 'DIRECT' || p === 'REJECT') return false;
				if (groupMap.has(p)) return hasRealProxies(p);
				return realNodeNames.has(p);
			});
			if (validProxies.length > 0) {
				g.proxies = validProxies;
			} else {
				// 若所有子分组皆无真实节点，回退至全部可用节点
				g.proxies = proxyNames.length > 0 ? [...proxyNames] : ['DIRECT'];
			}
		}
	}

	// 2. 优化节点选择与各策略组顺序：DIRECT 移至末尾，首位优先放入测速组或有效代理节点，杜绝首次加载断网
	for (const g of builtGroups) {
		if (g.name === '节点选择') {
			let proxies = [...(g.proxies || [])];
			// 查找首选测速组（如 AI自动测速、♻️ 自动选择）
			let autoTestGroup = null;
			for (const cand of ['AI自动测速', '♻️ 自动选择']) {
				if (groupMap.has(cand) && hasRealProxies(cand)) {
					autoTestGroup = cand;
					break;
				}
			}

			const nonDirect = proxies.filter(p => p !== 'DIRECT' && p !== 'REJECT');
			const directItems = proxies.filter(p => p === 'DIRECT' || p === 'REJECT');

			if (autoTestGroup) {
				const filteredNonDirect = nonDirect.filter(p => p !== autoTestGroup);
				proxies = [autoTestGroup, ...filteredNonDirect, ...directItems];
			} else {
				proxies = [...nonDirect, ...directItems];
			}

			if (proxies.length === 0) proxies.push('DIRECT');
			g.proxies = Array.from(new Set(proxies));
		} else if (g.type === 'select' && g.name !== '全球直连' && g.name !== '全球拦截' && g.name !== '应用净化') {
			const hasReal = g.proxies.some(p => realNodeNames.has(p) || (groupMap.has(p) && hasRealProxies(p)));
			if (hasReal && g.proxies.includes('DIRECT')) {
				const rest = g.proxies.filter(p => p !== 'DIRECT' && p !== 'REJECT');
				const tail = g.proxies.filter(p => p === 'DIRECT' || p === 'REJECT');
				g.proxies = [...rest, ...tail];
			}
		}
	}

	// 最终防环检查：破除任何潜在的循环引用（有向图拓扑无环化）
	breakCycles(builtGroups);

	// 构建 YAML proxy-groups
	yaml += `\nproxy-groups:\n`;
	yaml += builtGroups.map(formatProxyGroupYaml).join('\n\n') + '\n';

	// 5. Rule-providers (根据 rule 文件名与扩展名自适应 format: text / yaml，彻底杜绝 payload 报错)
	const seenProviderNames = new Set();
	const providerEntries = rulesets.map((r, idx) => {
		const cleanUrl = r.url.split('?')[0].split('#')[0].toLowerCase();
		const isTextList = cleanUrl.endsWith('.list') || cleanUrl.endsWith('.txt');
		const format = isTextList ? 'text' : 'yaml';
		const ext = isTextList ? 'list' : 'yaml';
		return {
			name: extractRuleProviderName(r.url, idx, seenProviderNames),
			group: r.group,
			url: applyGhProxy(r.url, ghProxy, workerRuleBase, format),
			format,
			ext,
			behavior: r.behavior || 'classical',
			interval: r.interval || 86400
		};
	});

	if (providerEntries.length > 0) {
		yaml += `\nrule-providers:\n`;
		providerEntries.forEach(p => {
			yaml += `  ${p.name}:
    type: http
    behavior: ${p.behavior}
    format: ${p.format}
    url: ${JSON.stringify(p.url)}
    path: ./ruleset/${p.name}.${p.ext}
    interval: ${p.interval}
`;
		});
	}

	// 6. 分流规则
	yaml += `\nrules:\n`;
	const order = subConfigParsed?.ruleOrder ?? [...providerEntries.keys(), ...directRules];
	const matchDirectRules = [];
	for (const entry of order) {
		if (typeof entry === 'number') {
			const p = providerEntries[entry];
			yaml += `  - RULE-SET,${p.name},${p.group}\n`;
		} else if (entry.startsWith('MATCH,')) {
			matchDirectRules.push(entry);
		} else {
			yaml += `  - ${entry}\n`;
		}
	}

	const hasLan = directRules.some(r => r.includes('GEOIP,LAN'));
	const hasCn = directRules.some(r => r.includes('GEOIP,CN'));

	if (!hasLan) yaml += `  - GEOIP,LAN,DIRECT,no-resolve\n`;
	if (!hasCn) yaml += `  - GEOIP,CN,DIRECT,no-resolve\n`;

	if (matchDirectRules.length > 0) {
		for (const mr of matchDirectRules) {
			yaml += `  - ${mr}\n`;
		}
	} else {
		const finalGroup = ['漏网之鱼', '🐟 漏网之鱼', '节点选择'].find(name => groupMap.has(name) && (name === '节点选择' || neededGroups.has(name)))
			|| builtGroups[0]?.name || 'DIRECT';
		yaml += `  - MATCH,${finalGroup}\n`;
	}

	return yaml;
}

// ==========================================
// 6. 原生 Base64 生成器
// ==========================================

export function generateBase64Config(nodes) {
	const uris = nodes.filter(node => node.type !== 'masque').map(n => nodeToUri(n)).filter(Boolean);
	return base64Encode(uris.join('\n'));
}

// ==========================================
// 7. Clash YAML 覆写引擎 (Clash Party 规范深度合并)
// ==========================================

function splitKeyVal(line, listItem = false) {
	let inSingle = false, inDouble = false;
	for (let i = 0; i < line.length; i++) {
		const ch = line[i];
		if (inDouble && ch === '\\') { i++; continue; }
		if (ch === "'" && !inDouble) inSingle = !inSingle;
		else if (ch === '"' && !inSingle) inDouble = !inDouble;
		else if (ch === ':' && !inSingle && !inDouble) {
			if (listItem && i + 1 < line.length && !/\s/.test(line[i + 1])) continue;
			return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
		}
	}
	return listItem ? null : [line.trim(), ''];
}

function parseYamlValue(val) {
	val = val.trim();
	if (val === 'true') return true;
	if (val === 'false') return false;
	if (val === 'null' || val === '~' || val === '') return null;
	if (val === '{}') return {};
	if (val.startsWith('[') && val.endsWith(']')) {
		const inner = val.slice(1, -1).trim();
		if (!inner) return [];
		const items = [];
		let current = '', inSingle = false, inDouble = false;
		for (let i = 0; i < inner.length; i++) {
			const ch = inner[i];
			if (ch === "'" && !inDouble) inSingle = !inSingle;
			else if (ch === '"' && !inSingle) inDouble = !inDouble;
			else if (ch === ',' && !inSingle && !inDouble) {
				items.push(parseYamlValue(current.trim()));
				current = '';
				continue;
			}
			current += ch;
		}
		if (current.trim()) items.push(parseYamlValue(current.trim()));
		return items;
	}
	if (/^-?\d+$/.test(val)) return parseInt(val, 10);
	if (/^-?\d+\.\d+$/.test(val)) return parseFloat(val);
	if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
		if (val.startsWith('"')) {
			try { return JSON.parse(val); } catch {}
		}
		return val.slice(1, -1).replace(/''/g, "'");
	}
	return val;
}

export function parseYaml(yamlStr) {
	if (!yamlStr) return {};
	const rawLines = yamlStr.split('\n');
	const lines = [];

	for (let i = 0; i < rawLines.length; i++) {
		let line = rawLines[i];
		let inSingle = false, inDouble = false, commentIdx = -1;
		for (let j = 0; j < line.length; j++) {
			const ch = line[j];
			if (inDouble && ch === '\\') { j++; continue; }
			if (ch === "'" && !inDouble) inSingle = !inSingle;
			else if (ch === '"' && !inSingle) inDouble = !inDouble;
			else if (ch === '#' && !inSingle && !inDouble) {
				if (j === 0 || /\s/.test(line[j - 1])) {
					commentIdx = j;
					break;
				}
			}
		}
		if (commentIdx !== -1) line = line.slice(0, commentIdx);
		if (!line.trim()) continue;

		const indent = line.search(/\S/);
		lines.push({ indent, text: line.trim() });
	}

	let cursor = 0;

	// YAML 允许映射键与其列表的短横线同级，如 dns: 后紧接同缩进的 - 1.1.1.1。
	function hasNestedValue(indent) {
		const next = lines[cursor];
		return next && (next.indent > indent || (next.indent === indent && /^-(?: |$)/.test(next.text)));
	}

	function parseBlock(currentIndent) {
		if (cursor >= lines.length) return null;

		const first = lines[cursor];
		if (first.indent < currentIndent) return null;

		if (first.text.startsWith('- ') || first.text === '-') {
			const list = [];
			const listIndent = first.indent;
			while (cursor < lines.length && lines[cursor].indent === listIndent && (lines[cursor].text.startsWith('- ') || lines[cursor].text === '-')) {
				const lineObj = lines[cursor];
				cursor++;
				const itemText = lineObj.text.slice(1).trim();
				const pair = itemText.includes(':') ? splitKeyVal(itemText, true) : null;

				if (!itemText) {
					if (cursor < lines.length && lines[cursor].indent > listIndent) {
						list.push(parseBlock(lines[cursor].indent));
					} else {
						list.push(null);
					}
				} else if (pair) {
					const [kRaw, vRaw] = pair;
					let k = kRaw;
					if ((k.startsWith('"') && k.endsWith('"')) || (k.startsWith("'") && k.endsWith("'"))) {
						k = k.slice(1, -1);
					}
					const obj = {};
					if (vRaw) {
						setConfigValue(obj, k, parseYamlValue(vRaw));
					} else if (cursor < lines.length && lines[cursor].indent > listIndent) {
						setConfigValue(obj, k, parseBlock(lines[cursor].indent));
					} else {
						setConfigValue(obj, k, null);
					}

					while (cursor < lines.length && lines[cursor].indent > listIndent && !lines[cursor].text.startsWith('- ')) {
						const nextLine = lines[cursor];
						const [nkRaw, nvRaw] = splitKeyVal(nextLine.text);
						cursor++;
						let nk = nkRaw;
						if ((nk.startsWith('"') && nk.endsWith('"')) || (nk.startsWith("'") && nk.endsWith("'"))) {
							nk = nk.slice(1, -1);
						}
						if (nvRaw) {
							setConfigValue(obj, nk, parseYamlValue(nvRaw));
						} else if (hasNestedValue(nextLine.indent)) {
							setConfigValue(obj, nk, parseBlock(lines[cursor].indent));
						} else {
							setConfigValue(obj, nk, null);
						}
					}
					list.push(obj);
				} else {
					list.push(parseYamlValue(itemText));
				}
			}
			return list;
		}

		const map = {};
		const mapIndent = first.indent;
		while (cursor < lines.length && lines[cursor].indent === mapIndent) {
			const lineObj = lines[cursor];
			if (lineObj.text.startsWith('- ')) break;

			const [keyRaw, valStr] = splitKeyVal(lineObj.text);
			cursor++;
			let key = keyRaw;
			if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
				key = key.slice(1, -1);
			}

			if (valStr) {
				setConfigValue(map, key, parseYamlValue(valStr));
			} else {
				if (hasNestedValue(mapIndent)) {
					setConfigValue(map, key, parseBlock(lines[cursor].indent));
				} else {
					setConfigValue(map, key, null);
				}
			}
		}
		return map;
	}

	return parseBlock(0) || {};
}

function isObject(val) {
	return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function isSafeConfigKey(key) {
	return !['__proto__', 'constructor', 'prototype'].includes(key.trim().replace(/^\+|[!+]$/g, '').trim());
}

function setConfigValue(target, key, value) {
	if (isSafeConfigKey(key)) target[key] = value;
}

export function deepMerge(target, other, isOverride = true) {
	if (!target || !isObject(target)) target = {};
	if (!other || !isObject(other)) return target;

	for (const key of Object.keys(other)) {
		if (!isSafeConfigKey(key)) continue;
		if (isObject(other[key])) {
			if (key.endsWith('!')) {
				const k = key.slice(0, -1).trim();
				target[k] = other[key];
			} else {
				const k = key.trim();
				if (!Object.hasOwn(target, k) || !isObject(target[k])) target[k] = {};
				deepMerge(target[k], other[key], isOverride);
			}
		} else if (Array.isArray(other[key])) {
			if (isOverride && key.startsWith('+')) {
				const k = key.slice(1).trim();
				if (!target[k] || !Array.isArray(target[k])) target[k] = [];
				target[k] = [...other[key], ...target[k]];
			} else if (isOverride && key.endsWith('+')) {
				const k = key.slice(0, -1).trim();
				if (!target[k] || !Array.isArray(target[k])) target[k] = [];
				target[k] = [...target[k], ...other[key]];
			} else {
				const k = key.trim();
				target[k] = other[key];
			}
		} else {
			target[key] = other[key];
		}
	}
	return target;
}

function formatYamlKey(key) {
	if (typeof key !== 'string') key = String(key);
	if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
		return key;
	}
	if (
		/^[*&!%@`|>?[\]{},#~]/.test(key) ||
		key.includes(':') ||
		key.includes(' ') ||
		key.includes(',') ||
		key.includes('#') ||
		key.startsWith('-') ||
		key.startsWith('+')
	) {
		return JSON.stringify(key);
	}
	return key;
}

function formatYamlScalar(val) {
	if (val === null || val === undefined) return '';
	if (typeof val === 'boolean') return val ? 'true' : 'false';
	if (typeof val === 'number') return String(val);
	const str = String(val);
	if (str === '') return '""';
	if (str === 'true' || str === 'false' || str === 'null' || str === '~') return `"${str}"`;
	if (str.startsWith('"') || str.startsWith("'") || /:(?:\s|$)/.test(str)) return JSON.stringify(str);
	if (
		/^[*&!%@`|>?[\]{},#~]/.test(str) ||
		str.startsWith('-') ||
		str.startsWith('+') ||
		str.includes('#') ||
		str.startsWith(' ') ||
		str.endsWith(' ') ||
		str.includes('\n') ||
		str.includes('\r')
	) {
		return JSON.stringify(str);
	}
	return str;
}

export function dumpYaml(obj, indent = 0) {
	if (!obj) return '';
	const pad = ' '.repeat(indent);
	let out = '';

	if (Array.isArray(obj)) {
		for (const item of obj) {
			if (isObject(item)) {
				const keys = Object.keys(item);
				if (keys.length === 0) {
					out += `${pad}- {}\n`;
				} else {
					const firstKey = keys[0];
					const firstVal = item[firstKey];
					const formattedFirstKey = formatYamlKey(firstKey);
					if (isObject(firstVal) || Array.isArray(firstVal)) {
						out += `${pad}- ${formattedFirstKey}:\n${dumpYaml(firstVal, indent + 4)}`;
					} else {
						out += `${pad}- ${formattedFirstKey}: ${formatYamlScalar(firstVal)}\n`;
					}
					for (let i = 1; i < keys.length; i++) {
						const k = keys[i];
						const v = item[k];
						const formattedK = formatYamlKey(k);
						if (isObject(v) || Array.isArray(v)) {
							out += `${pad}  ${formattedK}:\n${dumpYaml(v, indent + 4)}`;
						} else {
							out += `${pad}  ${formattedK}: ${formatYamlScalar(v)}\n`;
						}
					}
				}
			} else if (Array.isArray(item)) {
				out += `${pad}-\n${dumpYaml(item, indent + 2)}`;
			} else {
				out += `${pad}- ${formatYamlScalar(item)}\n`;
			}
		}
	} else if (isObject(obj)) {
		for (const [k, v] of Object.entries(obj)) {
			const formattedKey = formatYamlKey(k);
			if (isObject(v)) {
				if (Object.keys(v).length === 0) {
					out += `${pad}${formattedKey}: {}\n`;
				} else {
					out += `${pad}${formattedKey}:\n${dumpYaml(v, indent + 2)}`;
				}
			} else if (Array.isArray(v)) {
				if (v.length === 0) {
					out += `${pad}${formattedKey}: []\n`;
				} else {
					out += `${pad}${formattedKey}:\n${dumpYaml(v, indent + 2)}`;
				}
			} else {
				out += `${pad}${formattedKey}: ${formatYamlScalar(v)}\n`;
			}
		}
	}
	return out;
}

export function isValidMihomoFakeIpDomain(domain) {
	if (!domain || typeof domain !== 'string') return false;
	const d = domain.trim();
	if (!d) return false;
	let stripped = d;
	if (stripped.startsWith('+.')) {
		stripped = stripped.slice(2);
	}
	const labels = stripped.split('.');
	for (const label of labels) {
		if (label.includes('*') && label !== '*') {
			return false; // '*' wildcard must occupy the entire label
		}
	}
	return true;
}

export function sanitizeDnsFakeIpFilter(dns) {
	if (!dns || typeof dns !== 'object') return;
	if (dns['fake-ip-filter-mode'] === 'rule') {
		delete dns['fake-ip-filter-mode'];
	}
	if (Array.isArray(dns['fake-ip-filter'])) {
		const candidates = [];
		for (const item of dns['fake-ip-filter']) {
			if (typeof item !== 'string') continue;
			const trimmed = item.trim();
			const parts = trimmed.split(',').map(s => s.trim());
			if (parts.length >= 3) {
				const [type, val, action] = parts;
				if (action.toLowerCase() === 'real-ip') {
					if (type.toUpperCase() === 'DOMAIN-SUFFIX') {
						candidates.push(`+.${val}`);
					} else if (type.toUpperCase() === 'DOMAIN-KEYWORD') {
						if (val.toLowerCase() === 'time') {
							candidates.push('time.*.com', 'time.windows.com', 'time.apple.com');
						} else if (val.toLowerCase() === 'ntp') {
							candidates.push('+.pool.ntp.org', '*.ntp.org.cn');
						}
					} else if (type.toUpperCase() === 'DOMAIN') {
						candidates.push(val);
					}
				}
			} else if (parts.length === 2 && parts[0].toUpperCase() === 'MATCH') {
				// skip MATCH,fake-ip as it's default in blacklist mode
			} else {
				candidates.push(trimmed);
			}
		}

		const seen = new Set();
		const sanitized = [];
		for (const d of candidates) {
			if (isValidMihomoFakeIpDomain(d) && !seen.has(d)) {
				seen.add(d);
				sanitized.push(d);
			}
		}
		dns['fake-ip-filter'] = sanitized;
	}
}

export function applyYamlOverride(baseYaml, overrideYaml) {
	if (!overrideYaml || !overrideYaml.trim()) return baseYaml;
	try {
		const baseObj = parseYaml(baseYaml);
		const overrideObj = parseYaml(overrideYaml);
		const mergedObj = deepMerge(baseObj, overrideObj, true);
		if (mergedObj.dns) {
			sanitizeDnsFakeIpFilter(mergedObj.dns);
		}
		return dumpYaml(mergedObj);
	} catch (err) {
		console.error('Error in applyYamlOverride:', err);
		return baseYaml;
	}
}

export async function loadOverrideConfig(source, ghProxy = 'worker') {
	if (!source || !source.trim()) return null;
	const cleanSource = source.trim();

	// 如果直接是 YAML 文本内容（包含多行或关键字段结构）
	if (cleanSource.includes('\n') || cleanSource.includes(': ') || cleanSource.includes(':\n')) {
		return cleanSource;
	}

	const now = Date.now();
	const cached = overrideConfigCache.get(cleanSource);
	if (cached && (now - cached.time < 600000)) {
		return cached.text;
	}

	if (cleanSource.startsWith('http://') || cleanSource.startsWith('https://')) {
		const candidates = getFailoverUrls(cleanSource, ghProxy && ghProxy.startsWith('http') ? ghProxy : '');
		for (const cand of candidates) {
			try {
				const text = await fetchTextWithTimeout(cand, 3500);
				if (text && /^\s*['"]?[\w+.-]+[!+]?['"]?\s*:(?:\s|$)/m.test(text)) {
					setCacheWithLimit(overrideConfigCache, cleanSource, { text, time: now }, MAX_CACHE_ENTRIES);
					return text;
				}
			} catch (e) {
				console.warn(`Fetch override candidate ${cand} failed:`, e.message);
			}
		}
	}

	return cached ? cached.text : null;
}

// ==========================================
// 8. 辅助功能函数与网络请求
// ==========================================

async function parseTextLines(text) {
	if (!text) return [];
	const out = [];
	const rawLines = text.replace(/[\r]+/g, '\n').split('\n');
	for (const rawLine of rawLines) {
		const trimmed = rawLine.trim();
		if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
		const lower = trimmed.toLowerCase();
		if (lower.startsWith(CFIP_PREFIX) || lower.startsWith(DIALER_PROXY_PREFIX)) {
			out.push(trimmed);
			continue;
		}
		// 单引号可出现在 URI 名称中（encodeURIComponent 不转义它），只识别包裹链接的引号。
		const parts = trimmed.split(/[\t"|]+|(?<=')[\s,]*(?='[a-z][a-z0-9+.-]*:\/\/)/i);
		for (const part of parts) {
			const cleanPart = part.trim().replace(/^'(.*)'$/, '$1').trim();
			if (cleanPart && !cleanPart.startsWith('#') && !cleanPart.startsWith('//')) {
				out.push(cleanPart);
			}
		}
	}
	return out;
}

async function parseSubscription(content, envScv) {
	if (!content || looksLikeHtml(content)) return { nodes: [] };
	if (isValidBase64(content)) content = base64Decode(content);
	if (/^proxies\s*:/m.test(content)) return { yaml: true, nodes: parseClashProxies(content) };
	const lines = await parseTextLines(content);
	return { nodes: lines.map(line => parseNode(line, envScv)).filter(n => n?.server && n.port) };
}

async function fetchSubscriptions(subUrls, envScv) {
	if (!subUrls || subUrls.length === 0) return [];
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), 4000);

	try {
		const promises = subUrls.map(async (url) => {
			try {
				const res = await fetch(url, {
					headers: getRequestHeadersForUrl(url),
					signal: controller.signal
				});
				if (res.ok) {
					const content = await res.text();
					const source = await parseSubscription(content, envScv);
					if (source.nodes.length) {
						subscriptionCache.delete(url);
						if (content.length <= 256 * 1024) {
							setCacheWithLimit(subscriptionCache, url, { content, time: Date.now() }, 12);
						}
						return source;
					}
				} else if (res.status >= 400 && res.status < 500 && ![408, 429].includes(res.status)) {
					subscriptionCache.delete(url);
					return { nodes: [] };
				}
			} catch {
				console.warn('Remote subscription download or parsing failed');
			}
			const cached = subscriptionCache.get(url);
			if (cached && Date.now() - cached.time < SUB_FALLBACK_MS) {
				return { ...await parseSubscription(cached.content, envScv), stale: true };
			}
			subscriptionCache.delete(url);
			return { nodes: [] };
		});
		return await Promise.all(promises);
	} finally {
		clearTimeout(timeout);
	}
}

function md5(string) {
	function rotateLeft(lValue, iShiftBits) {
		return (lValue << iShiftBits) | (lValue >>> (32 - iShiftBits));
	}
	function addUnsigned(lX, lY) {
		let lX4 = lX & 0x40000000;
		let lY4 = lY & 0x40000000;
		let lX8 = lX & 0x80000000;
		let lY8 = lY & 0x80000000;
		let lResult = (lX & 0x3fffffff) + (lY & 0x3fffffff);
		if (lX4 & lY4) return lResult ^ 0x80000000 ^ lX8 ^ lY8;
		if (lX4 | lY4) {
			if (lResult & 0x40000000) return lResult ^ 0xc0000000 ^ lX8 ^ lY8;
			else return lResult ^ 0x40000000 ^ lX8 ^ lY8;
		} else return lResult ^ lX8 ^ lY8;
	}
	function F(x, y, z) { return (x & y) | ((~x) & z); }
	function G(x, y, z) { return (x & z) | (y & (~z)); }
	function H(x, y, z) { return x ^ y ^ z; }
	function I(x, y, z) { return y ^ (x | (~z)); }
	function FF(a, b, c, d, x, s, ac) {
		a = addUnsigned(a, addUnsigned(addUnsigned(F(b, c, d), x), ac));
		return addUnsigned(rotateLeft(a, s), b);
	}
	function GG(a, b, c, d, x, s, ac) {
		a = addUnsigned(a, addUnsigned(addUnsigned(G(b, c, d), x), ac));
		return addUnsigned(rotateLeft(a, s), b);
	}
	function HH(a, b, c, d, x, s, ac) {
		a = addUnsigned(a, addUnsigned(addUnsigned(H(b, c, d), x), ac));
		return addUnsigned(rotateLeft(a, s), b);
	}
	function II(a, b, c, d, x, s, ac) {
		a = addUnsigned(a, addUnsigned(addUnsigned(I(b, c, d), x), ac));
		return addUnsigned(rotateLeft(a, s), b);
	}
	function convertToWordArray(string) {
		let lWordCount;
		let lMessageLength = string.length;
		let lNumberOfWords_temp1 = lMessageLength + 8;
		let lNumberOfWords_temp2 = (lNumberOfWords_temp1 - (lNumberOfWords_temp1 % 64)) / 64;
		let lNumberOfWords = (lNumberOfWords_temp2 + 1) * 16;
		let lWordArray = Array(lNumberOfWords - 1);
		let lBytePosition = 0;
		let lByteCount = 0;
		while (lByteCount < lMessageLength) {
			lWordCount = (lByteCount - (lByteCount % 4)) / 4;
			lBytePosition = (lByteCount % 4) * 8;
			lWordArray[lWordCount] = (lWordArray[lWordCount] | (string.charCodeAt(lByteCount) << lBytePosition));
			lByteCount++;
		}
		lWordCount = (lByteCount - (lByteCount % 4)) / 4;
		lBytePosition = (lByteCount % 4) * 8;
		lWordArray[lWordCount] = lWordArray[lWordCount] | (0x80 << lBytePosition);
		lWordArray[lNumberOfWords - 2] = lMessageLength << 3;
		lWordArray[lNumberOfWords - 1] = lMessageLength >>> 29;
		return lWordArray;
	}
	function wordToHex(lValue) {
		let WordToHexValue = "", WordToHexValue_temp = "", lByte, lCount;
		for (lCount = 0; lCount <= 3; lCount++) {
			lByte = (lValue >>> (lCount * 8)) & 255;
			WordToHexValue_temp = "0" + lByte.toString(16);
			WordToHexValue = WordToHexValue + WordToHexValue_temp.substr(WordToHexValue_temp.length - 2, 2);
		}
		return WordToHexValue;
	}

	let x = convertToWordArray(unescape(encodeURIComponent(string)));
	let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
	const S11 = 7, S12 = 12, S13 = 17, S14 = 22;
	const S21 = 5, S22 = 9, S23 = 14, S24 = 20;
	const S31 = 4, S32 = 11, S33 = 16, S34 = 23;
	const S41 = 6, S42 = 10, S43 = 15, S44 = 21;

	for (let k = 0; k < x.length; k += 16) {
		let AA = a, BB = b, CC = c, DD = d;
		a = FF(a, b, c, d, x[k + 0], S11, 0xd76aa478);
		d = FF(d, a, b, c, x[k + 1], S12, 0xe8c7b756);
		c = FF(c, d, a, b, x[k + 2], S13, 0x242070db);
		b = FF(b, c, d, a, x[k + 3], S14, 0xc1bdceee);
		a = FF(a, b, c, d, x[k + 4], S11, 0xf57c0faf);
		d = FF(d, a, b, c, x[k + 5], S12, 0x4787c62a);
		c = FF(c, d, a, b, x[k + 6], S13, 0xa8304613);
		b = FF(b, c, d, a, x[k + 7], S14, 0xfd469501);
		a = FF(a, b, c, d, x[k + 8], S11, 0x698098d8);
		d = FF(d, a, b, c, x[k + 9], S12, 0x8b44f7af);
		c = FF(c, d, a, b, x[k + 10], S13, 0xffff5bb1);
		b = FF(b, c, d, a, x[k + 11], S14, 0x895cd7be);
		a = FF(a, b, c, d, x[k + 12], S11, 0x6b901122);
		d = FF(d, a, b, c, x[k + 13], S12, 0xfd987193);
		c = FF(c, d, a, b, x[k + 14], S13, 0xa679438e);
		b = FF(b, c, d, a, x[k + 15], S14, 0x49b40821);

		a = GG(a, b, c, d, x[k + 1], S21, 0xf61e2562);
		d = GG(d, a, b, c, x[k + 6], S22, 0xc040b340);
		c = GG(c, d, a, b, x[k + 11], S23, 0x265e5a51);
		b = GG(b, c, d, a, x[k + 0], S24, 0xe9b6c7aa);
		a = GG(a, b, c, d, x[k + 5], S21, 0xd62f105d);
		d = GG(d, a, b, c, x[k + 10], S22, 0x02441453);
		c = GG(c, d, a, b, x[k + 15], S23, 0xd8a1e681);
		b = GG(b, c, d, a, x[k + 4], S24, 0xe7d3fbc8);
		a = GG(a, b, c, d, x[k + 9], S21, 0x21e1cde6);
		d = GG(d, a, b, c, x[k + 14], S22, 0xc33707d6);
		c = GG(c, d, a, b, x[k + 3], S23, 0xf4d50d87);
		b = GG(b, c, d, a, x[k + 8], S24, 0x455a14ed);
		a = GG(a, b, c, d, x[k + 13], S21, 0xa9e3e905);
		d = GG(d, a, b, c, x[k + 2], S22, 0xfcefa3f8);
		c = GG(c, d, a, b, x[k + 7], S23, 0x676f02d9);
		b = GG(b, c, d, a, x[k + 12], S24, 0x8d2a4c8a);

		a = HH(a, b, c, d, x[k + 5], S31, 0xfffa3942);
		d = HH(d, a, b, c, x[k + 8], S32, 0x8771f681);
		c = HH(c, d, a, b, x[k + 11], S33, 0x6d9d6122);
		b = HH(b, c, d, a, x[k + 14], S34, 0xfde5380c);
		a = HH(a, b, c, d, x[k + 1], S31, 0xa4beea44);
		d = HH(d, a, b, c, x[k + 4], S32, 0x4bdecfa9);
		c = HH(c, d, a, b, x[k + 7], S33, 0xf6bb4b60);
		b = HH(b, c, d, a, x[k + 10], S34, 0xbebfbc70);
		a = HH(a, b, c, d, x[k + 13], S31, 0x289b7ec6);
		d = HH(d, a, b, c, x[k + 0], S32, 0xeaa127fa);
		c = HH(c, d, a, b, x[k + 3], S33, 0xd4ef3085);
		b = HH(b, c, d, a, x[k + 6], S34, 0x04881d05);
		a = HH(a, b, c, d, x[k + 9], S31, 0xd9d4d039);
		d = HH(d, a, b, c, x[k + 12], S32, 0xe6db99e5);
		c = HH(c, d, a, b, x[k + 15], S33, 0x1fa27cf8);
		b = HH(b, c, d, a, x[k + 2], S34, 0xc4ac5665);

		a = II(a, b, c, d, x[k + 0], S41, 0xf4292244);
		d = II(d, a, b, c, x[k + 7], S42, 0x432aff97);
		c = II(c, d, a, b, x[k + 14], S43, 0xab9423a7);
		b = II(b, c, d, a, x[k + 5], S44, 0xfc93a039);
		a = II(a, b, c, d, x[k + 12], S41, 0x655b59c3);
		d = II(d, a, b, c, x[k + 3], S42, 0x8f0ccc92);
		c = II(c, d, a, b, x[k + 10], S43, 0xffeff47d);
		b = II(b, c, d, a, x[k + 1], S44, 0x85845dd1);
		a = II(a, b, c, d, x[k + 8], S41, 0x6fa87e4f);
		d = II(d, a, b, c, x[k + 15], S42, 0xfe2ce6e0);
		c = II(c, d, a, b, x[k + 6], S43, 0xa3014314);
		b = II(b, c, d, a, x[k + 13], S44, 0x4e0811a1);
		a = II(a, b, c, d, x[k + 4], S41, 0xf7537e82);
		d = II(d, a, b, c, x[k + 11], S42, 0xbd3af235);
		c = II(c, d, a, b, x[k + 2], S43, 0x2ad7d2bb);
		b = II(b, c, d, a, x[k + 9], S44, 0xeb86d391);

		a = addUnsigned(a, AA);
		b = addUnsigned(b, BB);
		c = addUnsigned(c, CC);
		d = addUnsigned(d, DD);
	}
	return (wordToHex(a) + wordToHex(b) + wordToHex(c) + wordToHex(d)).toLowerCase();
}

export async function MD5MD5(text) {
	try {
		const encoder = new TextEncoder();
		const firstPass = await crypto.subtle.digest('MD5', encoder.encode(text));
		const firstPassArray = Array.from(new Uint8Array(firstPass));
		const firstHex = firstPassArray.map(b => b.toString(16).padStart(2, '0')).join('');
		const secondPass = await crypto.subtle.digest('MD5', encoder.encode(firstHex.slice(7, 27)));
		return Array.from(new Uint8Array(secondPass)).map(b => b.toString(16).padStart(2, '0')).join('').toLowerCase();
	} catch {
		const firstHex = md5(text);
		return md5(firstHex.slice(7, 27));
	}
}

async function sendMessage(type, ip, add_data = "", botToken = "", chatId = "") {
	if (botToken !== '' && chatId !== '') {
		let msg = "";
		try {
			const response = await fetch(`http://ip-api.com/json/${ip}?lang=zh-CN`);
			if (response.ok) {
				const ipInfo = await response.json();
				msg = `${type}\nIP: ${ip}\n国家: ${ipInfo.country}\n城市: ${ipInfo.city}\n组织: ${ipInfo.org}\nASN: ${ipInfo.as}\n${add_data}`;
			} else {
				msg = `${type}\nIP: ${ip}\n${add_data}`;
			}
		} catch {
			msg = `${type}\nIP: ${ip}\n${add_data}`;
		}

		const tgUrl = `https://api.telegram.org/bot${botToken}/sendMessage?chat_id=${chatId}&parse_mode=HTML&text=${encodeURIComponent(msg)}`;
		return fetch(tgUrl, {
			headers: { 'User-Agent': 'Mozilla/5.0 Chrome/90.0.4430.72' }
		}).catch(() => {});
	}
}

async function proxyURL(targetProxyURL, url) {
	const urls = await parseTextLines(targetProxyURL);
	const fullURL = urls[Math.floor(Math.random() * urls.length)];
	let parsedURL = new URL(fullURL);
	let URLProtocol = parsedURL.protocol.slice(0, -1) || 'https';
	let URLHostname = parsedURL.hostname;
	let URLPathname = parsedURL.pathname.replace(/\/$/, '') + url.pathname;
	let newURL = `${URLProtocol}://${URLHostname}${URLPathname}${parsedURL.search}`;

	const response = await fetch(newURL);
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers: response.headers
	});
}

async function nginx() {
	return `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
body { width: 35em; margin: 0 auto; font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
<p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at <a href="http://nginx.com/">nginx.com</a>.</p>
<p><em>Thank you for using nginx.</em></p>
</body>
</html>`;
}

const SETTINGS_PATH = 'settings.v1.json';
const SETTINGS_FIELDS = ['link', 'subConfig', 'ghProxy', 'override'];

function validSettings(data) {
	return isObject(data) && SETTINGS_FIELDS.every(key => !Object.hasOwn(data, key) || typeof data[key] === 'string');
}

async function readSettings(kv) {
	const snapshot = await kv.get(SETTINGS_PATH);
	if (snapshot != null) {
		const saved = JSON.parse(snapshot);
		if (!validSettings(saved)) throw new Error('Invalid saved settings');
		return saved;
	}
	// 首次成功保存前只读旧键，保留管理员主动保存的空列表和空覆写。
	const [link, subConfig, ghProxy, override] = await Promise.all(
		['LINK.txt', 'CONFIG.txt', 'GHPROXY.txt', 'OVERRIDE.txt'].map(key => kv.get(key))
	);
	return {
		link: link ?? await kv.get('/LINK.txt') ?? undefined,
		subConfig: subConfig ?? undefined, ghProxy: ghProxy ?? undefined, override: override ?? undefined
	};
}

async function saveSettings(request, kv, saved) {
	const body = await request.text();
	let data = { link: body };
	if (request.headers.get('Content-Type')?.toLowerCase().includes('application/json') || body.trimStart().startsWith('{')) {
		try { data = JSON.parse(body); }
		catch { return new Response('配置 JSON 格式无效', { status: 400 }); }
		if (!validSettings(data) || !SETTINGS_FIELDS.some(key => Object.hasOwn(data, key))) {
			return new Response('请提供有效的配置字段，值必须是字符串', { status: 400 });
		}
	}
	const next = { ...saved };
	for (const key of SETTINGS_FIELDS) {
		if (Object.hasOwn(data, key)) next[key] = key === 'link' ? data[key] : data[key].trim();
	}
	try {
		await kv.put(SETTINGS_PATH, JSON.stringify(next));
		return new Response('保存成功', { headers: { 'Cache-Control': 'no-store' } });
	} catch {
		return new Response('保存失败，请稍后重试', { status: 500 });
	}
}

// ==========================================
// 9. KV 网页管理界面
// ==========================================

function escapeHtml(value) {
	const replacements = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
	return String(value ?? '').replace(/[&<>"']/g, character => replacements[character]);
}

function serializeForScript(value) {
	return JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
}

function renderKVPage(request, env, content, guest, currentSubConfig, currentGhProxy = 'worker', currentOverride = '', currentToken = '', subName = '') {
	const url = new URL(request.url);
	const mytoken = currentToken || env.TOKEN || '';
	const FileName = subName || env.SUBNAME || DEFAULT_FILENAME;

	const adminAutoUrl = `${url.origin}/${encodeURIComponent(mytoken)}`;
	const adminClashUrl = adminAutoUrl + '?clash';
	const adminB64Url = adminAutoUrl + '?b64';
	const adminClashImport = `clash://install-config?url=${encodeURIComponent(adminClashUrl)}`;

	const guestTokenVal = guest || 'sub';
	const guestAutoUrl = `${url.origin}/${encodeURIComponent(guestTokenVal)}`;
	const guestClashUrl = guestAutoUrl + '?clash';
	const guestB64Url = guestAutoUrl + '?b64';
	const guestClashImport = `clash://install-config?url=${encodeURIComponent(guestClashUrl)}`;

	const pageIconPaths = {
		brand: '<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><path d="M14 17.5h7m-3.5-3.5v7"/>',
		link: '<path d="m10 13 4-4m-6 7H7a5 5 0 0 1 0-10h3m4 0h3a5 5 0 0 1 0 10h-3" transform="rotate(-35 12 12)"/>',
		globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a17 17 0 0 1 0 18 17 17 0 0 1 0-18Z"/>',
		route: '<path d="M5 6h9a4 4 0 0 1 0 8H9a4 4 0 0 0 0 8m8-19 3 3-3 3"/><circle cx="5" cy="6" r="2"/><path d="M6 19h12"/>',
		code: '<path d="m8 7-5 5 5 5m8-10 5 5-5 5m-3-14-2 18"/>',
		copy: '<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>',
		qr: '<path d="M3 3h6v6H3zm12 0h6v6h-6zM3 15h6v6H3zm12 0h2v2h-2zm6 0v3h-3v3h-3m6 0h.01M12 3v1m0 5v3H3m9 5v4m6-9h3"/>',
		download: '<path d="M12 3v12m-4-4 4 4 4-4M5 16v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3"/>',
		settings: '<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="2" fill="currentColor" stroke="none"/><circle cx="16" cy="12" r="2" fill="currentColor" stroke="none"/><circle cx="10" cy="18" r="2" fill="currentColor" stroke="none"/>',
		layers: '<path d="m12 3 10 5-10 5L2 8l10-5Zm-9 9 9 5 9-5M3 17l9 5 9-5"/>',
		bolt: '<path d="m13 2-9 12h7l-1 8 10-12h-7l1-8Z"/>',
		nodes: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M11 6.5h6m-6 11h6"/>',
		plus: '<path d="M12 5v14M5 12h14"/>',
		tidy: '<path d="m15 4 5 5M4 20l3-8L17 2l5 5L12 17l-8 3Zm3-8 5 5M3 4h4M5 2v4"/>',
		trash: '<path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7"/>',
		file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Zm0 0v6h6M8 13h8m-8 4h5"/>',
		save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h12l4 4v12a2 2 0 0 1-2 2Z"/><path d="M7 3v6h10V3M7 21v-8h10v8"/>',
		arrow: '<path d="M5 12h14m-5-5 5 5-5 5"/>',
		lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
		shield: '<path d="m12 2 9 4v6c0 5-9 10-9 10S3 17 3 12V6l9-4Z"/><path d="m8 12 3 3 5-6"/>'
	};
	const pageIcon = name => '<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + pageIconPaths[name] + '</svg>';
	const subscriptionCard = (title, description, link, icon, tag, importUrl = '') => `
		<div class="link-row${importUrl ? ' link-row-featured' : ''}">
			<div class="link-info"><span class="subscription-icon">${pageIcon(icon)}</span><span class="subscription-tag">${tag}</span></div>
			<h3 class="subscription-title">${escapeHtml(title)}</h3>
			<p class="subscription-desc">${escapeHtml(description)}</p>
			<div class="link-input-group">
				<div class="link-text" title="${escapeHtml(link)}">${escapeHtml(link)}</div>
				<div class="btn-group">
					<button class="btn btn-primary" type="button" onclick="${escapeHtml('copyText(' + serializeForScript(link) + ')')}">${pageIcon('copy')}复制链接</button>
					${importUrl ? '<a class="btn" href="' + escapeHtml(importUrl) + '" title="一键导入到本地 Clash 客户端">' + pageIcon('download') + '一键导入</a>' : ''}
					<button class="btn btn-icon" type="button" onclick="${escapeHtml('showQr(' + serializeForScript(title) + ', ' + serializeForScript(link) + ')')}" aria-label="${escapeHtml(title)}二维码" title="显示二维码">${pageIcon('qr')}</button>
				</div>
			</div>
		</div>`;

	const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
	<title>${escapeHtml(FileName)} 汇聚订阅管理</title>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
	<style>
		/* Token system: ink + mint, drawn from the subscription URL / link preview itself.
		   Six named roles, each with a light and dark variant; link-surface and link-ink are
		   appearance-independent because they describe a code surface, not an appearance. */
		:root {
			--bg: #f4f7fa;
			--card-bg: #ffffff;
			--surface-soft: #eaf0f5;
			--text-main: #16273a;
			--text-muted: #526172;
			--primary: #0f766e;
			--primary-hover: #0b5f59;
			--primary-light: #dff3ee;
			--accent: #0f766e;
			--accent-light: #dff3ee;
			--on-accent: #ffffff;
			--border: #cdd9e3;
			--border-hover: #a9bacb;
			--input-bg: #eaf0f5;
			--link-surface: #122137;
			--link-ink: #c7e8df;
			--status-warning: #b45309;
			--status-success: #047857;
			--status-error: #dc2626;
			--shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.05);
			--shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.07), 0 2px 4px -2px rgba(0, 0, 0, 0.05);
			--shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.08), 0 4px 6px -4px rgba(0, 0, 0, 0.04);
			--radius-lg: 16px;
			--radius-md: 10px;
			--radius-sm: 6px;
			--font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
		}

		@media (prefers-color-scheme: dark) {
			:root {
				--bg: #0b1420;
				--card-bg: #121e2e;
				--surface-soft: #18273a;
				--text-main: #e8eef5;
				--text-muted: #a4b5c7;
				--primary: #5ee0bd;
				--primary-hover: #8bf0d2;
				--primary-light: #173c34;
				--accent: #5ee0bd;
				--accent-light: #173c34;
				--on-accent: #0b1420;
				--border: #33465c;
				--border-hover: #526a85;
				--input-bg: #18273a;
				--link-surface: #0a1524;
				--link-ink: #c7e8df;
				--status-warning: #fbbf24;
				--status-success: #5ee0bd;
				--status-error: #fca5a5;
				--shadow-sm: 0 1px 2px 0 rgba(0, 0, 0, 0.4);
				--shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.4);
				--shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.5);
			}
		}

		@media (prefers-contrast: more) {
			:root { --border: #8497a9; --border-hover: #526172; --text-muted: #3c4d5e; }
		}
		@media (prefers-contrast: more) and (prefers-color-scheme: dark) {
			:root { --border: #7d94ad; --border-hover: #c0d0e0; --text-muted: #c5d4e3; }
		}

		* { box-sizing: border-box; }
		body {
			margin: 0;
			padding: clamp(16px, 3vw, 32px) 16px;
			background: radial-gradient(circle at 12% 0%, color-mix(in srgb, var(--primary) 8%, transparent), transparent 28rem), var(--bg);
			color: var(--text-main);
			font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
			line-height: 1.5;
			-webkit-font-smoothing: antialiased;
		}

		.app-container {
			max-width: 1080px;
			margin: 0 auto;
		}

		/* Header Section */
		.header-card {
			background: linear-gradient(135deg, var(--accent-light), var(--card-bg));
			border: 1px solid var(--border);
			border-radius: var(--radius-lg);
			padding: 24px;
			margin-bottom: 20px;
			box-shadow: var(--shadow-sm);
			display: flex;
			flex-direction: column;
			gap: 12px;
		}
		.header-title-row {
			display: flex;
			align-items: center;
			justify-content: space-between;
			flex-wrap: wrap;
			gap: 12px;
		}
		.title-group {
			display: flex;
			align-items: center;
			gap: 12px;
		}
		.logo-icon {
			width: 44px;
			height: 44px;
			background: var(--primary);
			color: white;
			border-radius: 12px;
			display: flex;
			align-items: center;
			justify-content: center;
			font-size: 1.375rem;
			box-shadow: 0 4px 10px color-mix(in srgb, var(--primary) 25%, transparent);
		}
		h1 {
			margin: 0;
			font-size: 1.25rem;
			font-weight: 700;
			letter-spacing: -0.02em;
		}
		.subtitle {
			margin: 0;
			font-size: 0.8125rem;
			color: var(--text-muted);
		}
		.header-badges {
			display: flex;
			align-items: center;
			gap: 8px;
			flex-wrap: wrap;
		}
		.badge {
			padding: 4px 10px;
			border-radius: 20px;
			font-size: 0.75rem;
			font-weight: 500;
			display: inline-flex;
			align-items: center;
			gap: 4px;
		}
		.badge-success {
			background: var(--accent-light);
			color: var(--accent);
			border: 1px solid color-mix(in srgb, var(--primary) 22%, transparent);
		}
		.badge-primary {
			background: var(--primary-light);
			color: var(--primary);
			border: 1px solid color-mix(in srgb, var(--primary) 22%, transparent);
		}

		/* Main Cards */
		.card {
			background: var(--card-bg);
			border: 1px solid var(--border);
			border-radius: var(--radius-lg);
			padding: 22px;
			margin-bottom: 20px;
			box-shadow: var(--shadow-sm);
			transition: border-color 0.2s;
		}
		.card:hover {
			border-color: var(--border-hover);
		}
		.card-header {
			display: flex;
			align-items: center;
			justify-content: space-between;
			margin-bottom: 16px;
			padding-bottom: 12px;
			border-bottom: 1px solid var(--border);
		}
		.card-title {
			font-size: 1rem;
			font-weight: 600;
			display: flex;
			align-items: center;
			gap: 8px;
			margin: 0;
		}

		/* Subscription Tabs */
		.tab-nav {
			display: flex;
			gap: 8px;
			background: var(--input-bg);
			padding: 4px;
			border-radius: var(--radius-md);
			margin-bottom: 16px;
			border: 1px solid var(--border);
		}
		.tab-btn {
			flex: 1;
			padding: 8px 14px;
			border: none;
			border-radius: var(--radius-sm);
			background: transparent;
			color: var(--text-muted);
			font-size: 0.8125rem;
			font-weight: 600;
			cursor: pointer;
			transition: all 0.2s;
		}
		.tab-btn.active {
			background: var(--card-bg);
			color: var(--primary);
			box-shadow: var(--shadow-sm);
		}
		.tab-btn:focus-visible, .btn:focus-visible, .save-btn:focus-visible, .modal-close:focus-visible {
			outline: 3px solid var(--primary);
			outline-offset: 2px;
		}

		.config-grid {
			display: grid;
			grid-template-columns: repeat(2, minmax(0, 1fr));
			align-items: stretch;
			gap: 18px;
			margin-bottom: 20px;
		}
		.config-grid > .card {
			margin-bottom: 0;
		}
		.config-card-wide {
			grid-column: 1 / -1;
		}

		/* Link Row */
		.link-row {
			background: var(--input-bg);
			border: 1px solid var(--border);
			border-radius: var(--radius-md);
			padding: 12px 14px;
			margin-bottom: 12px;
			display: flex;
			flex-direction: column;
			gap: 8px;
		}
		.link-row:last-child { margin-bottom: 0; }
		.link-info {
			display: flex;
			align-items: center;
			justify-content: space-between;
			flex-wrap: wrap;
			gap: 6px;
		}
		.link-name {
			font-weight: 600;
			font-size: 0.8125rem;
			display: flex;
			align-items: center;
			gap: 6px;
		}
		.link-input-group {
			display: flex;
			align-items: center;
			gap: 8px;
			min-width: 0;
		}
		.link-text {
			flex: 1;
			min-width: 0;
			background: var(--card-bg);
			border: 1px solid var(--border);
			border-radius: var(--radius-sm);
			padding: 8px 10px;
			font-family: var(--font-mono);
			font-size: 0.75rem;
			color: var(--text-main);
			overflow: hidden;
			text-overflow: ellipsis;
			white-space: nowrap;
		}
		.btn-group {
			display: flex;
			align-items: center;
			gap: 6px;
			flex-shrink: 0;
		}
		.btn {
			padding: 7px 12px;
			border-radius: var(--radius-sm);
			border: 1px solid var(--border);
			background: var(--card-bg);
			color: var(--text-main);
			font-size: 0.75rem;
			font-weight: 500;
			cursor: pointer;
			display: inline-flex;
			align-items: center;
			gap: 5px;
			transition: all 0.15s ease;
			text-decoration: none;
		}
		.btn:hover {
			background: var(--input-bg);
			border-color: var(--border-hover);
		}
		.btn-primary {
			background: var(--primary);
			border-color: var(--primary);
			color: white;
		}
		.btn-primary:hover {
			background: var(--primary-hover);
			border-color: var(--primary-hover);
		}

		/* Form Inputs */
		.form-group {
			margin-bottom: 16px;
		}
		.form-group:last-child { margin-bottom: 0; }
		.form-label {
			display: block;
			font-size: 0.8125rem;
			font-weight: 600;
			margin-bottom: 6px;
		}
		.form-desc {
			font-size: 0.75rem;
			color: var(--text-muted);
			margin-top: 4px;
			line-height: 1.65;
		}
		.input-text, .input-select {
			width: 100%;
			padding: 10px 12px;
			background: var(--input-bg);
			border: 1px solid var(--border);
			border-radius: var(--radius-md);
			color: var(--text-main);
			font-size: 0.8125rem;
			font-family: var(--font-mono);
			outline: none;
			transition: all 0.15s;
		}
		textarea.input-text { resize: vertical; line-height: 1.5; min-width: 0; }
		.input-text:focus, .input-select:focus {
			border-color: var(--primary);
			box-shadow: 0 0 0 3px var(--primary-light);
		}
		.input-select {
			font-family: inherit;
			cursor: pointer;
		}

		/* Textarea Editor */
		.editor-header {
			display: flex;
			align-items: center;
			justify-content: space-between;
			margin-bottom: 8px;
			flex-wrap: wrap;
			gap: 8px;
		}
		.editor-stats {
			font-size: 0.75rem;
			color: var(--text-muted);
			display: flex;
			gap: 12px;
		}
		.editor-stat-item {
			display: inline-flex;
			align-items: center;
			gap: 4px;
		}
		.editor-textarea {
			width: 100%;
			min-height: 280px;
			padding: 12px;
			background: var(--input-bg);
			border: 1px solid var(--border);
			border-radius: var(--radius-md);
			color: var(--text-main);
			font-family: var(--font-mono);
			font-size: 0.8125rem;
			line-height: 1.5;
			resize: vertical;
			outline: none;
			transition: all 0.15s;
			white-space: pre;
		}
		.editor-textarea:focus {
			border-color: var(--primary);
			box-shadow: 0 0 0 3px var(--primary-light);
		}

		/* Actions Bar */
		.action-bar {
			display: flex;
			align-items: center;
			justify-content: space-between;
			margin-top: 16px;
			flex-wrap: wrap;
			gap: 12px;
		}
		.save-btn {
			padding: 10px 24px;
			background: var(--primary);
			color: white;
			border: none;
			border-radius: var(--radius-md);
			font-size: 0.875rem;
			font-weight: 600;
			cursor: pointer;
			display: inline-flex;
			align-items: center;
			gap: 6px;
			box-shadow: 0 2px 8px color-mix(in srgb, var(--primary) 22%, transparent);
			transition: all 0.15s;
		}
		.save-status {
			min-height: 1.4em;
			font-size: 0.75rem;
			color: var(--text-muted);
		}
		.save-status.is-dirty { color: var(--status-warning); }
		.save-status.is-success { color: var(--status-success); }
		.save-status.is-error { color: var(--status-error); }
		.save-btn:hover {
			opacity: 0.95;
			transform: translateY(-1px);
		}
		.save-btn:active {
			transform: translateY(0);
		}
		.save-btn:disabled {
			opacity: 0.6;
			cursor: not-allowed;
			transform: none;
		}

		/* QR Code: a native dialog supplies the top layer, focus handling and Escape. */
		.qr-dialog {
			padding: 0;
			border: 1px solid var(--border);
			border-radius: var(--radius-lg);
			background: var(--card-bg);
			color: var(--text-main);
			max-width: min(340px, calc(100vw - 32px));
			width: 100%;
			box-shadow: var(--shadow-lg);
			animation: modalPop 0.2s ease-out;
		}
		.qr-panel { padding: 24px; text-align: center; }
		@keyframes modalPop {
			from { opacity: 0; transform: scale(0.95); }
			to { opacity: 1; transform: scale(1); }
		}
		.modal-title {
			font-size: 1rem;
			font-weight: 600;
			margin-top: 0;
			margin-bottom: 14px;
		}
		.qr-wrapper {
			display: inline-block;
			padding: 12px;
			/* The QR image stays on white in both appearances so scanners keep their contrast. */
			background: #ffffff;
			border-radius: 12px;
			box-shadow: var(--shadow-sm);
			border: 1px solid var(--border);
			margin-bottom: 14px;
		}
		.qr-hint { margin: 0 0 14px; color: var(--text-muted); }
		.qr-error { color: var(--status-error); }
		.modal-close {
			width: 100%;
			min-height: 44px;
			padding: 9px;
			border: 1px solid var(--border);
			border-radius: var(--radius-sm);
			background: var(--input-bg);
			color: var(--text-main);
			font-weight: 600;
			cursor: pointer;
			transition: background 0.15s;
		}
		.modal-close:hover {
			background: var(--surface-soft);
		}
		body:has(dialog[open]) { overflow: hidden; }
		.masque-import-dialog {
			width: min(1080px, calc(100vw - 40px));
			max-width: none;
			max-height: calc(100dvh - 40px);
			padding: 0;
			border: 1px solid var(--border);
			border-radius: 20px;
			background: var(--card-bg);
			color: var(--text-main);
			box-shadow: 0 24px 80px color-mix(in srgb, var(--link-surface) 45%, transparent);
			overflow: hidden;
		}
		.masque-import-dialog::backdrop, .qr-dialog::backdrop { background: color-mix(in srgb, var(--link-surface) 70%, transparent); backdrop-filter: blur(6px); }
		.masque-import-dialog [hidden] { display: none !important; }
		.masque-import-inner { display: flex; flex-direction: column; max-height: calc(100dvh - 42px); }
		.masque-dialog-header { display: flex; flex: 0 0 auto; align-items: center; justify-content: space-between; gap: 16px; padding: 22px 26px; border-bottom: 1px solid var(--border); }
		.masque-title-group { display: flex; align-items: center; gap: 13px; min-width: 0; }
		.masque-title-icon { display: grid; place-items: center; flex: 0 0 42px; height: 42px; color: var(--primary); background: var(--accent-light); border: 1px solid var(--border); border-radius: 13px; }
		.masque-title-icon svg { width: 23px; height: 23px; }
		.masque-dialog-header h3 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
		.masque-dialog-header .form-desc { margin: 5px 0 0; }
		.masque-header-actions { display: flex; align-items: center; gap: 16px; flex: 0 0 auto; }
		.masque-client-badge { color: var(--primary); background: var(--accent-light); border: 1px solid var(--border); border-radius: 7px; padding: 4px 8px; font-size: 0.75rem; font-weight: 600; white-space: nowrap; }
		.masque-icon-close { width: 32px; height: 32px; border: 0; border-radius: 8px; background: transparent; color: var(--text-muted); cursor: pointer; font-size: 1.4375rem; }
		.masque-icon-close:hover { color: var(--text-main); background: var(--input-bg); }
		.masque-workspace { display: grid; flex: 1 1 auto; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); grid-template-rows: minmax(0, 1fr); min-height: 0; overflow: hidden; }
		.masque-settings { min-width: 0; padding: 22px 26px; overflow: auto; overscroll-behavior: contain; scrollbar-width: thin; scrollbar-color: var(--border-hover) transparent; }
		.masque-file-row { display: flex; align-items: center; gap: 13px; flex-wrap: wrap; padding: 13px; border: 1px dashed var(--primary); border-radius: 11px; background: var(--accent-light); }
		.masque-file-row .btn { flex: 0 0 auto; border-color: var(--border); background: var(--card-bg); color: var(--primary); font-size: 0.75rem; padding: 8px 11px; box-shadow: var(--shadow-sm); }
		.masque-file-meta { display: grid; min-width: 0; gap: 3px; flex: 1; }
		.masque-file-name { color: var(--text-main); font-size: 0.75rem; font-weight: 600; overflow-wrap: anywhere; }
		.masque-file-types { color: var(--text-muted); font-size: 0.75rem; }
		.masque-import-dialog .form-desc { font-size: 0.75rem; line-height: 1.6; }
		.masque-import-status { margin: 9px 0 20px; color: var(--text-muted); font-size: 0.75rem; line-height: 1.65; overflow-wrap: anywhere; }
		.masque-section-heading { display: flex; align-items: center; gap: 9px; margin: 19px 0 11px; font-size: 0.8125rem; font-weight: 650; }
		.masque-section-heading:first-child { margin-top: 0; }
		.masque-section-number { display: grid; place-items: center; width: 20px; height: 20px; color: var(--primary); background: var(--accent-light); border-radius: 6px; font: 600 0.75rem/1 ui-monospace, Consolas, monospace; }
		.masque-section-divider { grid-column: 1 / -1; padding-top: 4px; margin: 3px 0 0; border-top: 1px solid var(--border); }
		.masque-import-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 13px 14px; margin: 0 0 18px; }
		.masque-import-fields .form-group { margin: 0; }
		.masque-import-fields .form-label { color: var(--text-muted); font-size: 0.75rem; font-weight: 500; margin-bottom: 6px; }
		.masque-import-fields .input-text, .masque-import-fields .input-select { min-height: 38px; padding: 8px 10px; border-radius: 8px; background-color: var(--card-bg); font-size: 0.75rem; }
		.masque-import-fields .input-text:disabled { background: var(--surface-soft); color: var(--text-muted); }
		.masque-option-heading { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
		.masque-option-heading .form-label { margin: 0; }
		.masque-include-toggle { display: inline-flex; align-items: center; gap: 5px; color: var(--text-muted); font-size: 0.75rem; cursor: pointer; }
		.masque-import-dialog input[type=checkbox] { width: 14px; height: 14px; margin: 0; accent-color: var(--primary); cursor: pointer; }
		.masque-check-row { display: flex; align-items: center; gap: 7px; min-height: 38px; color: var(--text-muted); font-size: 0.75rem; }
		.masque-field-help { grid-column: 1 / -1; margin: -4px 0 0; color: var(--text-muted); font-size: 0.75rem; line-height: 1.6; }
		.masque-field-help a { color: var(--primary); text-underline-offset: 3px; }
		.masque-advanced { margin: 2px 0 0; border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
		.masque-import-dialog summary { cursor: pointer; color: var(--text-muted); font-size: 0.75rem; font-weight: 600; }
		.masque-advanced .masque-import-fields { margin: 16px 0 2px; }
		.masque-preview-panel { display: flex; flex-direction: column; gap: 16px; min-width: 0; padding: 22px; border-left: 1px solid var(--border); background: var(--surface-soft); overflow: auto; overscroll-behavior: contain; scrollbar-width: thin; }
		.masque-preview-heading { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
		.masque-preview-heading h4 { margin: 0; font-size: 0.8125rem; }
		.masque-preview-heading span { font-size: 0.75rem; color: var(--primary); background: var(--accent-light); padding: 3px 7px; border-radius: 5px; }
		.masque-preview-panel .form-desc { margin: 7px 0 0; font-size: 0.75rem; }
		.masque-source-card { border: 1px solid var(--border); border-radius: 10px; background: var(--card-bg); padding: 12px; }
		.masque-import-source { max-height: 174px; overflow: auto; margin: 10px 0 0; padding: 12px; border: 1px solid var(--border); border-radius: 7px; background: var(--surface-soft); color: var(--text-muted); white-space: pre-wrap; overflow-wrap: anywhere; font: 0.75rem/1.7 ui-monospace, SFMono-Regular, Consolas, monospace; scrollbar-width: thin; }
		.masque-link-card { min-width: 0; }
		.masque-link-card .form-label { display: flex; align-items: center; gap: 7px; margin-bottom: 10px; font-size: 0.75rem; font-weight: 600; }
		.masque-code-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--primary); }
		.masque-link-preview { display: block; width: 100%; min-height: 190px; padding: 14px; resize: vertical; border: 1px solid var(--border-hover); border-radius: 10px; background: var(--link-surface); color: var(--link-ink); white-space: pre-wrap; word-break: break-all; overflow-wrap: anywhere; font: 0.75rem/1.8 ui-monospace, SFMono-Regular, Consolas, monospace; scrollbar-width: thin; }
		.masque-link-preview::placeholder { color: color-mix(in srgb, var(--link-ink) 65%, transparent); }
		.masque-link-preview:focus { border-color: var(--primary); outline: 3px solid color-mix(in srgb, var(--primary) 45%, transparent); }
		.masque-link-warning { margin: 9px 0 0; min-height: 2.8em; color: var(--text-muted); font-size: 0.75rem; line-height: 1.6; overflow-wrap: anywhere; }
		.masque-link-warning.is-ready { color: var(--status-success); }
		.masque-link-warning.is-error { color: var(--status-error); }
		.masque-preview-note { padding: 11px 12px; border: 1px solid var(--border); border-radius: 9px; color: var(--text-muted); background: var(--card-bg); font-size: 0.75rem; line-height: 1.7; }
		.masque-preview-note strong { display: block; color: var(--text-main); font-weight: 500; }
		.masque-dialog-footer { display: flex; flex: 0 0 auto; align-items: center; justify-content: space-between; gap: 16px; padding: 15px 26px; border-top: 1px solid var(--border); background: var(--card-bg); }
		.masque-footer-note { margin: 0; color: var(--text-muted); font-size: 0.75rem; line-height: 1.65; }
		.masque-footer-note strong { display: block; color: var(--text-main); font-weight: 500; }
		.masque-dialog-actions { display: flex; justify-content: flex-end; gap: 9px; flex-wrap: wrap; }
		.masque-dialog-actions .btn { min-height: 38px; border-radius: 8px; font-size: 0.75rem; padding: 8px 13px; }
		.masque-dialog-actions .save-btn { min-height: 38px; border-radius: 8px; padding: 8px 16px; font-size: 0.75rem; box-shadow: var(--shadow-sm); }
		.masque-dialog-actions .btn:disabled { opacity: .45; cursor: not-allowed; }
		.masque-empty-state { display: none; min-height: 230px; place-content: center; text-align: center; color: var(--text-muted); }
		#masqueImportControls[hidden] + .masque-empty-state { display: grid; }
		.masque-empty-state strong { color: var(--text-main); font-size: 0.8125rem; font-weight: 500; }
		.masque-empty-state p { max-width: 250px; font-size: 0.75rem; line-height: 1.7; }
		.masque-import-dialog :is(button, summary, input[type=checkbox]):focus-visible { outline: 3px solid var(--primary); outline-offset: 3px; }
		@media (max-width: 760px) {
			.masque-import-dialog { width: calc(100vw - 20px); max-height: calc(100dvh - 20px); border-radius: 15px; }
			.masque-import-inner { max-height: calc(100dvh - 22px); }
			.masque-dialog-header { padding: 16px; }
			.masque-dialog-header h3 { font-size: 1.0625rem; }
			.masque-title-icon { flex-basis: 36px; height: 36px; border-radius: 10px; }
			.masque-client-badge { display: none; }
			.masque-dialog-header .form-desc { font-size: 0.75rem; }
			.masque-workspace { display: block; overflow: auto; overscroll-behavior: contain; }
			.masque-settings { overflow: visible; padding: 17px 16px; }
			.masque-preview-panel { overflow: visible; border-left: 0; border-top: 1px solid var(--border); padding: 18px 16px; gap: 14px; }
			.masque-import-fields { gap: 12px; }
			.masque-import-fields .input-text, .masque-import-fields .input-select { min-height: 42px; font-size: 1rem; }
			.masque-link-preview { min-height: 142px; resize: none; font-size: 0.75rem; }
			.masque-dialog-footer { padding: 12px 16px max(12px, env(safe-area-inset-bottom)); }
			.masque-footer-note { display: none; }
			.masque-dialog-actions { display: grid; width: 100%; grid-template-columns: auto 1fr 1.4fr; gap: 8px; }
			.masque-dialog-actions .btn, .masque-dialog-actions .save-btn { min-height: 42px; padding: 8px; justify-content: center; white-space: nowrap; }
		}
		@media (max-width: 420px) {
			.masque-import-fields { grid-template-columns: minmax(0, 1fr); }
			.masque-import-status { margin-bottom: 16px; }
			.masque-link-preview { min-height: 156px; }
		}

		/* Toast Notification */
		.toast {
			position: fixed;
			bottom: 24px;
			right: 24px;
			padding: 10px 18px;
			background: var(--link-surface);
			color: var(--link-ink);
			border-radius: var(--radius-md);
			box-shadow: var(--shadow-lg);
			font-size: 0.8125rem;
			font-weight: 500;
			display: flex;
			align-items: center;
			gap: 8px;
			z-index: 1100;
			opacity: 0;
			transform: translateY(12px);
			transition: all 0.25s ease;
			pointer-events: none;
		}
		.toast.show {
			opacity: 1;
			transform: translateY(0);
		}

		@media (max-width: 760px) {
			body {
				padding: 16px 12px calc(16px + env(safe-area-inset-bottom, 0px));
			}
			.header-card, .card {
				padding: 18px;
				border-radius: 14px;
			}
			.header-card { gap: 16px; }
			.config-grid {
				grid-template-columns: minmax(0, 1fr);
				gap: 14px;
				margin-bottom: 14px;
			}
			.config-card-wide { grid-column: auto; }
			.card-header {
				align-items: flex-start;
				gap: 10px;
			}
			.link-input-group {
				align-items: stretch;
				flex-direction: column;
			}
			.link-text {
				width: 100%;
				white-space: normal;
				overflow-wrap: anywhere;
				line-height: 1.55;
			}
			.btn-group { width: 100%; flex-wrap: wrap; }
			.btn-group .btn { flex: 1 1 116px; justify-content: center; min-height: 40px; }
			.tab-nav { display: grid; grid-template-columns: 1fr; }
			.tab-btn { min-height: 42px; text-align: left; }
			.input-text, .input-select { min-height: 44px; font-size: 1rem; }
			.editor-textarea { min-height: 250px; font-size: 0.8125rem; }
			.action-bar {
				position: sticky;
				bottom: 0;
				z-index: 10;
				margin: 16px -18px -18px;
				padding: 12px 18px calc(12px + env(safe-area-inset-bottom, 0px));
				border-top: 1px solid var(--border);
				border-radius: 0 0 14px 14px;
				background: var(--card-bg);
			}
			.save-btn { min-height: 44px; padding: 10px 18px; }
			.toast {
				left: 12px;
				right: 12px;
				bottom: calc(16px + env(safe-area-inset-bottom, 0px));
				justify-content: center;
			}
		}

		@media (max-width: 420px) {
			body { padding-left: 10px; padding-right: 10px; }
			.header-title-row { align-items: flex-start; }
			.title-group { align-items: flex-start; }
			.logo-icon { flex: 0 0 40px; width: 40px; height: 40px; }
			.header-badges { gap: 6px; }
			.badge { padding: 4px 8px; font-size: 0.75rem; }
			.card-header { flex-direction: column; }
			.card-header > .btn-group { width: 100%; }
			.card-header > .btn-group .btn { flex: 1 1 100px; }
			.editor-stats { flex-wrap: wrap; gap: 6px 12px; }
			.action-bar { align-items: stretch; flex-direction: column; }
			.save-btn { width: 100%; justify-content: center; }
		}

		/* Management workspace: keep all component overrides inside the dashboard. */
		body:has(> .dashboard) { background: var(--bg); padding: 0 24px; }
		.dashboard { max-width: 1200px; padding-bottom: 112px; }
		.dashboard [hidden] { display: none !important; }
		.dashboard .ui-icon { width: 18px; height: 18px; flex: 0 0 auto; }
		.dashboard :is(section, div)[id] { scroll-margin-top: 24px; }
		.dashboard .dashboard-header { position: sticky; top: 0; z-index: 15; display: flex; flex-direction: row; align-items: center; justify-content: space-between; gap: 24px; min-height: 75px; padding: 0 18px; margin: 0 -18px 28px; background: color-mix(in srgb, var(--bg) 76%, transparent); border: 0; border-bottom: 1px solid var(--border); border-radius: 0; box-shadow: none; backdrop-filter: blur(14px); }
		.dashboard-brand { display: flex; align-items: center; gap: 11px; color: var(--text-main); text-decoration: none; font-size: 0.9375rem; font-weight: 700; letter-spacing: -0.01em; }
		.dashboard-brand > span:last-child { display: grid; gap: 1px; }
		.dashboard-brand small { color: var(--text-muted); font-size: 0.75rem; font-weight: 400; letter-spacing: .6px; }
		.dashboard .logo-icon { width: 36px; height: 36px; flex: 0 0 36px; color: var(--primary); background: var(--accent-light); border: 1px solid var(--border); border-radius: 10px; box-shadow: none; }
		.dashboard .logo-icon .ui-icon { width: 21px; height: 21px; }
		.dashboard-nav { display: flex; align-items: center; gap: 6px; margin-left: auto; }
		.dashboard-nav a { padding: 8px 12px; color: var(--text-muted); font-size: 0.75rem; font-weight: 500; text-decoration: none; border-radius: 7px; transition: background .15s, color .15s; }
		.dashboard-nav a:hover { color: var(--primary); background: var(--primary-light); }
		.dashboard-intro { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 25px; }
		.dashboard-eyebrow { margin: 0 0 8px; color: var(--text-muted); font-size: 0.75rem; letter-spacing: .6px; }
		.dashboard h1 { font-size: 1.75rem; font-weight: 700; letter-spacing: -0.02em; line-height: 1.35; }
		.dashboard .subtitle { margin: 8px 0 0; font-size: 0.75rem; }
		.dashboard .btn { min-height: 35px; border-radius: 7px; padding: 7px 11px; gap: 6px; font-size: 0.75rem; font-weight: 500; }
		.dashboard .btn .ui-icon { width: 14px; height: 14px; }
		.dashboard .dashboard-shortcut { min-height: 36px; padding: 8px 13px; margin-top: 17px; color: var(--text-main); }
		.dashboard .dashboard-shortcut .ui-icon { width: 15px; height: 15px; margin-left: 12px; }
		.dashboard .card { padding: 22px; border-radius: 13px; margin-bottom: 25px; box-shadow: var(--shadow-sm); }
		.dashboard .card:hover { border-color: var(--border); }
		.dashboard .card-header { padding: 0; margin-bottom: 20px; border: 0; gap: 16px; flex-direction: row; align-items: center; }
		.section-title-group { display: flex; align-items: center; min-width: 0; gap: 10px; }
		.section-icon { display: grid; flex: 0 0 33px; place-items: center; height: 33px; border-radius: 9px; color: var(--text-muted); background: var(--surface-soft); border: 1px solid var(--border); }
		.section-icon .ui-icon { width: 17px; height: 17px; }
		.dashboard .card-title { font-size: 1rem; font-weight: 700; line-height: 1.4; }
		.card-subtitle { margin: 3px 0 0; color: var(--text-muted); font-size: 0.75rem; line-height: 1.5; }
		.dashboard .tab-nav { display: flex; width: auto; padding: 3px; gap: 3px; margin: 0; background: var(--surface-soft); border: 1px solid var(--border); border-radius: 8px; flex: 0 0 auto; }
		.dashboard .tab-btn { display: inline-flex; align-items: center; justify-content: center; flex: 0 0 auto; gap: 6px; min-height: 30px; padding: 5px 12px; font-size: 0.75rem; text-align: center; border-radius: 5px; }
		.dashboard .tab-btn .ui-icon { width: 13px; height: 13px; }
		.dashboard .tab-btn.active { color: var(--primary); box-shadow: var(--shadow-sm); }
		.dashboard .tab-panel:not([hidden]) { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
		.dashboard .link-row { gap: 0; min-width: 0; padding: 17px; margin: 0; border-radius: 10px; background: var(--card-bg); }
		.dashboard .link-row-featured { border-color: color-mix(in srgb, var(--primary) 35%, var(--border)); background: linear-gradient(180deg, var(--accent-light), var(--card-bg) 65%); }
		.dashboard .link-info { flex-wrap: nowrap; align-items: center; margin-bottom: 12px; }
		.subscription-icon { display: grid; place-items: center; width: 32px; height: 32px; color: var(--text-muted); background: var(--surface-soft); border-radius: 8px; }
		.link-row-featured .subscription-icon { color: var(--primary); background: var(--accent-light); }
		.subscription-tag { color: var(--text-muted); font-size: 0.75rem; padding: 3px 7px; border: 1px solid var(--border); border-radius: 5px; white-space: nowrap; }
		.link-row-featured .subscription-tag { color: var(--primary); border-color: color-mix(in srgb, var(--primary) 30%, var(--border)); background: var(--accent-light); }
		.subscription-title { margin: 0; font-size: 0.9375rem; font-weight: 650; }
		.subscription-desc { margin: 5px 0 14px; color: var(--text-muted); font-size: 0.75rem; line-height: 1.6; }
		.dashboard .link-input-group { align-items: stretch; flex-direction: column; gap: 11px; }
		.dashboard .link-text { width: 100%; flex: auto; padding: 8px 9px; min-height: 33px; background: var(--surface-soft); border-radius: 6px; font-size: 0.75rem; color: var(--text-main); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; user-select: all; }
		.dashboard .link-input-group .btn-group { display: flex; width: 100%; flex-wrap: nowrap; gap: 7px; }
		.dashboard .link-input-group .btn-group .btn { flex: 1 1 auto; min-height: 32px; justify-content: center; white-space: nowrap; font-size: 0.75rem; padding: 6px 8px; }
		.dashboard .link-input-group .btn-group .btn-primary { color: var(--text-main); background: var(--card-bg); border-color: var(--border); }
		.dashboard .link-input-group .btn-group .btn-primary:hover { color: var(--primary); border-color: var(--primary); background: var(--primary-light); }
		.dashboard .link-input-group .btn-group .btn-icon { flex: 0 0 33px; width: 33px; padding: 6px; }
		.dashboard-section-heading { display: flex; align-items: baseline; gap: 12px; margin: 27px 0 12px; }
		.dashboard-section-heading h2 { margin: 0; color: var(--text-main); font-size: 0.8125rem; font-weight: 600; }
		.dashboard-section-heading p { margin: 0; color: var(--text-muted); font-size: 0.75rem; }
		.dashboard .config-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; margin-bottom: 25px; }
		.dashboard .config-card { display: flex; flex-direction: column; min-width: 0; margin: 0; padding: 20px; }
		.dashboard .config-card .card-header { align-items: flex-start; margin-bottom: 22px; }
		.dashboard .config-card .card-title { font-size: 1rem; }
		.dashboard .form-label { color: var(--text-muted); font-weight: 500; font-size: 0.75rem; margin-bottom: 7px; }
		.dashboard .form-group { margin-bottom: 15px; }
		.dashboard .input-text, .dashboard .input-select { min-height: 37px; padding: 8px 10px; font-size: 0.75rem; border-radius: 7px; background-color: var(--card-bg); }
		.dashboard .input-text::placeholder { color: var(--text-muted); }
		.dashboard .config-description { margin: auto 0 0; padding-top: 14px; border-top: 1px solid var(--border); color: var(--text-muted); font-size: 0.75rem; line-height: 1.8; }
		.dashboard .relay-status { display: flex; align-items: center; min-height: 37px; margin: 18px 0 15px; }
		.dashboard .relay-status .badge { font-size: 0.75rem; font-weight: 400; padding: 4px 8px; border-radius: 5px; }
		.dashboard .nodes-card { margin-bottom: 0; }
		.dashboard .nodes-card .card-header { flex-wrap: wrap; }
		.dashboard .node-toolbar { flex-wrap: wrap; gap: 7px; width: auto; }
		.dashboard .node-toolbar .btn { flex: 0 0 auto; min-height: 34px; }
		.dashboard .btn-import { border-color: var(--border); color: var(--primary); background: var(--primary-light); }
		.dashboard .btn-danger { color: var(--text-muted); }
		.dashboard .btn-danger:hover { color: var(--status-error); border-color: var(--status-error); background: var(--card-bg); }
		.editor-shell { overflow: hidden; border: 1px solid var(--border); border-radius: 9px; }
		.dashboard .editor-header { margin: 0; padding: 10px 13px; border-bottom: 1px solid var(--border); background: var(--surface-soft); gap: 10px; }
		.editor-file { display: inline-flex; align-items: center; gap: 7px; color: var(--text-muted); font: 0.75rem var(--font-mono); }
		.dashboard .editor-file .ui-icon { width: 13px; height: 13px; color: var(--text-muted); }
		.dashboard .editor-stats { gap: 14px; font-size: 0.75rem; }
		.dashboard .editor-textarea { display: block; min-height: 220px; padding: 15px; border: 0; border-radius: 0; background: var(--card-bg); color: var(--text-main); font-size: 0.75rem; line-height: 1.9; box-shadow: none; }
		.dashboard .editor-textarea:focus { box-shadow: inset 0 0 0 2px color-mix(in srgb, var(--primary) 40%, transparent); }
		.dashboard .editor-textarea::placeholder { color: var(--text-muted); }
		.editor-caption { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 7px 15px; margin: 11px 0 15px; font-size: 0.75rem; color: var(--text-muted); }
		.clear-undo { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; margin: 0 0 15px; padding: 11px 13px; border: 1px solid var(--border); border-left: 3px solid var(--status-warning); border-radius: 9px; background: var(--surface-soft); color: var(--text-muted); font-size: 0.8125rem; }
		.editor-protocols { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; font-family: var(--font-mono); }
		.editor-protocols > span { color: var(--border-hover); }
		.node-help { margin: 0; padding-top: 12px; border-top: 1px solid var(--border); color: var(--text-muted); font-size: 0.75rem; }
		.node-help summary { cursor: pointer; width: fit-content; }
		.node-help-content { padding: 5px 0 0; font-size: 0.75rem; line-height: 1.8; }
		.node-help-content p { margin: 10px 0 0; }
		.node-help-content strong { display: block; color: var(--text-main); font-weight: 500; }
		.node-help-content code { display: block; margin: 5px 0; padding: 8px 10px; background: var(--surface-soft); border: 1px solid var(--border); border-radius: 6px; overflow-wrap: anywhere; font: 0.75rem/1.7 var(--font-mono); }
		.node-help-content code:only-child { display: inline; }
		.dashboard .action-bar { position: fixed; z-index: 20; left: 50%; bottom: 17px; transform: translateX(-50%); width: min(1200px, calc(100% - 48px)); display: flex; flex-direction: row; align-items: center; justify-content: space-between; flex-wrap: nowrap; gap: 16px; margin: 0; padding: 13px 20px; border: 1px solid var(--border); border-radius: 11px; background: color-mix(in srgb, var(--card-bg) 78%, transparent); box-shadow: var(--shadow-lg); backdrop-filter: blur(14px); }
		.save-summary { display: grid; gap: 2px; min-width: 0; }
		.dashboard .save-status { color: var(--text-muted); min-height: 0; font-size: 0.75rem; }
		.dashboard .save-status.is-dirty { color: var(--status-warning); }
		.dashboard .save-status.is-success { color: var(--status-success); }
		.dashboard .save-status.is-error { color: var(--status-error); }
		.save-hint { color: var(--text-muted); font-size: 0.75rem; }
		.dashboard .save-btn { min-height: 38px; width: auto; flex: 0 0 auto; justify-content: center; padding: 9px 17px; border-radius: 7px; background: var(--primary); color: var(--on-accent); font-size: 0.75rem; gap: 8px; box-shadow: var(--shadow-sm); }
		.dashboard .save-btn .ui-icon { width: 15px; height: 15px; }
		.dashboard .save-btn:hover { background: var(--primary-hover); transform: none; opacity: 1; }
		.dashboard-footer { display: flex; align-items: center; justify-content: space-between; padding: 19px 2px 0; color: var(--text-muted); font-size: 0.75rem; }
		body:has(> .dashboard):not(:has(dialog[open])) > .toast { bottom: calc(102px + env(safe-area-inset-bottom, 0px)); }
		.dashboard :is(a, summary, button, input, select, textarea):focus-visible { outline: 3px solid var(--primary); outline-offset: 3px; border-radius: 5px; }
		.dashboard .subtitle { font-size: 0.8125rem; }

		/* Signature: 一个入口. The recommended subscription URL is the single ink surface on
		   the page, using the same monospace/mint language as the masque:// link preview.
		   Everything else stays quiet and lets the link carry the hierarchy. */
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child {
			grid-column: 1 / -1;
			padding: 22px;
			border-color: var(--link-surface);
			background: var(--link-surface);
			color: var(--link-ink);
			box-shadow: var(--shadow-md);
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .link-info { margin-bottom: 8px; }
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .subscription-icon {
			color: var(--link-ink); background: color-mix(in srgb, var(--link-ink) 12%, transparent);
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .subscription-tag {
			color: var(--link-ink); border-color: color-mix(in srgb, var(--link-ink) 35%, transparent); background: transparent;
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .subscription-title { color: var(--link-ink); font-size: 1.25rem; }
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .subscription-desc {
			color: color-mix(in srgb, var(--link-ink) 78%, var(--link-surface));
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .link-input-group { flex-direction: row; align-items: center; gap: 10px; }
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .link-text {
			font-size: 0.875rem; color: var(--link-ink);
			background: color-mix(in srgb, var(--link-ink) 10%, var(--link-surface));
			border-color: color-mix(in srgb, var(--link-ink) 25%, transparent);
			white-space: normal; overflow: visible; overflow-wrap: anywhere;
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group { flex: 0 0 auto; width: auto; }
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group .btn {
			color: var(--link-ink); background: transparent; border-color: color-mix(in srgb, var(--link-ink) 35%, transparent);
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group .btn-primary {
			color: var(--on-accent); background: var(--primary); border-color: var(--primary);
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group .btn:hover {
			background: color-mix(in srgb, var(--link-ink) 12%, transparent); border-color: var(--link-ink);
		}
		.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group .btn-primary:hover {
			color: var(--on-accent); background: var(--primary-hover); border-color: var(--primary-hover);
		}
		@media (max-width: 760px) {
			.dashboard .tab-panel:not([hidden]) > .link-row:first-child .link-input-group { flex-direction: column; align-items: stretch; }
			.dashboard .tab-panel:not([hidden]) > .link-row:first-child .btn-group { width: 100%; }
		}

		@media (max-width: 1000px) {
			.dashboard .config-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
			.dashboard .config-card:last-child { grid-column: 1 / -1; }
			.dashboard .config-card:last-child .form-group { display: grid; grid-template-columns: 125px minmax(0, 1fr); align-items: center; gap: 12px; }
			.dashboard .config-card:last-child .form-label { margin: 0; }
			.dashboard .config-card:last-child .config-description { padding-top: 12px; }
			.dashboard .tab-panel:not([hidden]) { gap: 10px; }
			.dashboard .link-row { padding: 13px; }
			.dashboard .link-input-group .btn-group .btn .ui-icon { display: none; }
			.dashboard .link-input-group .btn-group .btn-icon .ui-icon { display: block; }
		}
		@media (max-width: 760px) {
			body:has(> .dashboard) { padding: 0 16px; }
			.dashboard { padding-bottom: 110px; }
			.dashboard .dashboard-header { min-height: 64px; margin: 0 -16px 23px; padding: 0 16px; gap: 12px; }
			.dashboard-brand { font-size: 0.8125rem; }
			.dashboard-brand small { font-size: 0.75rem; }
			.dashboard-nav { max-width: 58%; gap: 2px; overflow-x: auto; scrollbar-width: none; }
			.dashboard-nav::-webkit-scrollbar { display: none; }
			.dashboard-nav a { flex: 0 0 auto; padding: 7px 8px; font-size: 0.75rem; }
			.dashboard-intro { margin-bottom: 21px; }
			.dashboard h1 { font-size: 1.5rem; }
			.dashboard-eyebrow { font-size: 0.75rem; }
			.dashboard .subtitle { max-width: 250px; font-size: 0.75rem; line-height: 1.7; }
			.dashboard .dashboard-shortcut { display: none; }
			.dashboard .card { padding: 17px; margin-bottom: 20px; }
			.dashboard .card-header { gap: 10px; margin-bottom: 17px; }
			.dashboard .tab-panel:not([hidden]) { grid-template-columns: 1fr; gap: 10px; }
			.dashboard .link-row { display: grid; grid-template-columns: 1fr; padding: 15px; }
			.dashboard .link-info { margin-bottom: 10px; }
			.dashboard .link-text { font-size: 0.75rem; min-height: 36px; }
			.dashboard .subscription-desc { font-size: 0.75rem; }
			.dashboard .link-input-group .btn-group .btn { min-height: 38px; font-size: 0.75rem; }
			.dashboard .link-input-group .btn-group .btn .ui-icon { display: block; }
			.dashboard .link-input-group .btn-group .btn-icon { flex-basis: 39px; width: 39px; }
			.dashboard .config-grid { grid-template-columns: 1fr; gap: 12px; margin-bottom: 20px; }
			.dashboard .config-card { margin-bottom: 0; padding: 18px; }
			.dashboard .config-card:last-child { grid-column: auto; }
			.dashboard .config-card:last-child .form-group { display: block; }
			.dashboard .config-card:last-child .form-label { margin-bottom: 7px; }
			.dashboard-section-heading { display: block; margin: 23px 0 11px; }
			.dashboard-section-heading p { margin-top: 4px; }
			.dashboard .form-label { font-size: 0.75rem; }
			.dashboard .input-text, .dashboard .input-select { min-height: 43px; font-size: 1rem; }
			.dashboard .config-description { font-size: 0.75rem; }
			.dashboard .node-toolbar { display: flex; width: 100%; gap: 7px; }
			.dashboard .node-toolbar .btn { flex: 1 1 auto; min-height: 39px; padding: 8px; font-size: 0.75rem; }
			.dashboard .node-toolbar .btn .ui-icon { width: 13px; height: 13px; }
			.dashboard .editor-header { padding: 10px; }
			.dashboard .editor-stats { flex-wrap: wrap; gap: 5px 10px; font-size: 0.75rem; }
			.dashboard .editor-textarea { min-height: 260px; padding: 12px; font-size: 0.75rem; }
			.editor-caption { font-size: 0.75rem; line-height: 1.65; }
			.dashboard .nodes-card { margin-bottom: 0; }
			.dashboard .action-bar { width: 100%; left: 0; bottom: 0; transform: none; padding: 12px 16px max(12px, env(safe-area-inset-bottom)); border-radius: 0; border-left: 0; border-right: 0; border-bottom: 0; gap: 10px; }
			.dashboard .save-status { font-size: 0.75rem; }
			.save-hint { font-size: 0.75rem; }
			.dashboard .save-btn { min-height: 42px; padding: 9px 13px; font-size: 0.75rem; }
			.dashboard-footer { font-size: 0.75rem; gap: 12px; }
		}
		@media (max-width: 420px) {
			.dashboard .dashboard-header { gap: 8px; }
			.dashboard-nav { max-width: 54%; }
			.dashboard-nav a { padding: 7px 6px; font-size: 0.75rem; }
			.dashboard .logo-icon { width: 32px; height: 32px; flex-basis: 32px; border-radius: 8px; }
			.dashboard-brand { gap: 8px; font-size: 0.75rem; }
			.dashboard .tab-btn { padding: 5px 9px; font-size: 0.75rem; }
			.dashboard .tab-btn .ui-icon { display: none; }
			.dashboard .subscriptions-card > .card-header { flex-wrap: wrap; }
			.dashboard .node-toolbar .btn { font-size: 0.75rem; gap: 4px; }
			.dashboard .node-toolbar .btn .ui-icon { display: none; }
		}
		@media (prefers-reduced-transparency: reduce) {
			.dashboard .dashboard-header { background: var(--bg); backdrop-filter: none; }
		.dashboard .action-bar { background: var(--card-bg); backdrop-filter: none; }
		}

		@media (prefers-reduced-motion: reduce) {
			*, *::before, *::after {
				animation-duration: 0.01ms !important;
				animation-iteration-count: 1 !important;
				transition-duration: 0.01ms !important;
				scroll-behavior: auto !important;
			}
		}
	</style>
</head>
<body>

<div class="app-container dashboard" id="top">
	<header class="header-card dashboard-header">
		<a class="dashboard-brand" href="#top" aria-label="返回页面顶部"><span class="logo-icon">${pageIcon('brand')}</span><span>${escapeHtml(FileName)}<small>订阅汇聚工作台</small></span></a>
		<nav class="dashboard-nav" aria-label="页面导航"><a href="#subscriptions">订阅链接</a><a href="#settings">配置设置</a><a href="#nodes">节点管理</a></nav>
	</header>

	<div class="dashboard-intro">
		<div><p class="dashboard-eyebrow">控制台 / 订阅管理</p><h1>汇聚订阅中心</h1><p class="subtitle">管理节点、订阅和分流规则，在一处完成配置。</p></div>
		<a class="btn dashboard-shortcut" href="#nodes">管理节点 ${pageIcon('arrow')}</a>
	</div>

	<section class="card subscriptions-card" id="subscriptions" aria-labelledby="subscriptionsTitle">
		<div class="card-header">
			<div class="section-title-group"><span class="section-icon">${pageIcon('link')}</span><div><h2 class="card-title" id="subscriptionsTitle">订阅链接</h2><p class="card-subtitle">选择适合客户端的订阅格式</p></div></div>
			<div class="tab-nav" role="tablist" aria-label="订阅权限">
				<button id="tab-admin-button" class="tab-btn active" role="tab" aria-selected="true" aria-controls="tab-admin" tabindex="0" onclick="switchTab('admin', event)">${pageIcon('lock')}管理员</button>
				<button id="tab-guest-button" class="tab-btn" role="tab" aria-selected="false" aria-controls="tab-guest" tabindex="-1" onclick="switchTab('guest', event)">${pageIcon('shield')}访客</button>
			</div>
		</div>
		<div id="tab-admin" class="tab-panel" role="tabpanel" aria-labelledby="tab-admin-button">
			${subscriptionCard('智能自适应订阅', '自动识别客户端，适合日常使用。', adminAutoUrl, 'globe', '自动识别')}
			${subscriptionCard('Clash / Mihomo', '支持分流规则、覆写与 MASQUE 节点。', adminClashUrl, 'route', '完整配置', adminClashImport)}
			${subscriptionCard('Base64 通用订阅', '适用于 v2rayN、v2rayNG 等客户端。', adminB64Url, 'code', '通用格式')}
		</div>
		<div id="tab-guest" class="tab-panel" role="tabpanel" aria-labelledby="tab-guest-button" hidden>
			${subscriptionCard('访客自适应订阅', '自动识别客户端，仅提供只读订阅。', guestAutoUrl, 'globe', '只读订阅')}
			${subscriptionCard('访客 Clash / Mihomo', '完整 Clash 配置，无后台管理权限。', guestClashUrl, 'route', '只读订阅', guestClashImport)}
			${subscriptionCard('访客 Base64 订阅', '通用节点订阅，无后台管理权限。', guestB64Url, 'code', '只读订阅')}
		</div>
	</section>

	<section class="settings-section" id="settings" aria-labelledby="settingsTitle">
		<div class="dashboard-section-heading"><h2 id="settingsTitle">配置设置</h2><p>按需调整分流规则、下载方式与覆写</p></div>
		<div class="config-grid">
			<section class="card config-card" aria-labelledby="rulesTitle">
				<div class="card-header"><div class="section-title-group"><span class="section-icon">${pageIcon('settings')}</span><div><h3 class="card-title" id="rulesTitle" title="Clash 规则转换配置 (SUBCONFIG)">分流规则</h3><p class="card-subtitle">规则集与策略组 · 对应环境变量 SUBCONFIG</p></div></div></div>
				<div class="form-group"><label class="form-label" for="subConfigInput">规则链接或 INI 文本</label><textarea rows="2" id="subConfigInput" class="input-text" spellcheck="false" placeholder="输入 .ini 链接或粘贴规则">${escapeHtml(currentSubConfig)}</textarea></div>
				<div class="form-group"><label class="form-label" for="subConfigPreset">快速选择预设</label><select class="input-select" id="subConfigPreset" onchange="applyPreset(this.value)">
					<option value="">选择常用规则集…</option>
					<option value="https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/my.ini">个人配置 · my.ini</option>
					<option value="https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_Mini.ini">ACL4SSR · 极简版</option>
					<option value="https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_MultiCountry.ini">ACL4SSR · 多国家分组</option>
					<option value="https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_AdblockPlus.ini">ACL4SSR · 广告过滤增强</option>
				</select></div>
				<p class="config-description">按规则配置生成策略组与分流规则，适用于 Clash / Mihomo 订阅。</p>
			</section>

			<section class="card config-card" aria-labelledby="accelerationTitle">
				<div class="card-header"><div class="section-title-group"><span class="section-icon">${pageIcon('bolt')}</span><div><h3 class="card-title" id="accelerationTitle">规则集加速与容灾中继</h3><p class="card-subtitle">资源下载与故障转移</p></div></div></div>
				<div class="form-group"><label class="form-label" for="ghProxySelect">下载方式</label><select class="input-select" id="ghProxySelect" onchange="onGhProxySelectChange(this.value)">
					<option value="worker">Worker 边缘中继 · 推荐</option>
					<option value="https://gh-proxy.com/">gh-proxy.com 镜像</option>
					<option value="https://ghfast.top/">ghfast.top 镜像</option>
					<option value="https://ghproxy.net/">ghproxy.net 镜像</option>
					<option value="direct">直连 GitHub</option>
					<option value="custom">自定义镜像…</option>
				</select></div>
				<div class="form-group" id="customGhProxyGroup" style="display:none;"><label class="form-label" for="ghProxyInput">自定义镜像前缀</label><input type="text" id="ghProxyInput" class="input-text" value="${escapeHtml(currentGhProxy)}" placeholder="https://gh-proxy.com/" /></div>
				<div class="relay-status"><span class="badge badge-success" id="ghProxyBadge">● 多源容灾保护</span></div>
				<p class="config-description">边缘中继支持多源故障转移与 24 小时缓存，可减少规则集下载失败。</p>
			</section>

			<section class="card config-card" aria-labelledby="overrideTitle">
				<div class="card-header"><div class="section-title-group"><span class="section-icon">${pageIcon('layers')}</span><div><h3 class="card-title" id="overrideTitle" title="Clash YAML 覆写配置 (OVERRIDE)">YAML 覆写</h3><p class="card-subtitle">统一定制客户端配置 · 对应环境变量 OVERRIDE</p></div></div></div>
				<div class="form-group"><label class="form-label" for="overrideInput">覆写链接或 YAML 文本</label><textarea rows="2" id="overrideInput" class="input-text" spellcheck="false" placeholder="输入 YAML 链接或粘贴配置，留空禁用">${escapeHtml(currentOverride || '')}</textarea></div>
				<div class="form-group"><label class="form-label" for="overridePreset">快速选择预设</label><select class="input-select" id="overridePreset" onchange="applyOverridePreset(this.value)">
					<option value="">选择覆写配置…</option>
					<option value="https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/override.yaml">个人配置 · DNS / TUN / 分流</option>
					<option value="none">不使用覆写</option>
				</select></div>
				<p class="config-description">支持 Clash Party 合并语义，统一管理 DNS、TUN 与自定义规则。</p>
			</section>
		</div>
	</section>

	<section class="card nodes-card" id="nodes" aria-labelledby="nodesTitle">
		<div class="card-header"><div class="section-title-group"><span class="section-icon">${pageIcon('nodes')}</span><div><h2 class="card-title" id="nodesTitle">节点与订阅</h2><p class="card-subtitle">每行一个节点链接或远程订阅地址</p></div></div><div class="btn-group node-toolbar">
			<button class="btn btn-import" id="masqueImportBtn" onclick="openMasqueImport()">${pageIcon('plus')}导入 MASQUE 文件</button>
			<button class="btn" onclick="formatDeduplicate()" title="去除重复行并整理">${pageIcon('tidy')}去重整理</button>
			<button class="btn btn-danger" onclick="clearEditor()" title="清空全部内容">${pageIcon('trash')}清空</button>
		</div></div>
		<div class="editor-shell">
			<div class="editor-header"><span class="editor-file">${pageIcon('file')}LINK.txt</span><div class="editor-stats"><span class="editor-stat-item" id="nodeCount">0 条节点 / 订阅</span><span class="editor-stat-item" id="charCount">0 字符</span></div></div>
			<textarea class="editor-textarea" id="content" spellcheck="false" aria-label="节点与订阅列表" placeholder="每行填写一个节点链接或远程订阅地址…" oninput="updateStats()">${escapeHtml(content)}</textarea>
		</div>
		<div class="editor-caption"><span class="editor-protocols">VLESS <span>·</span> VMess <span>·</span> Trojan <span>·</span> SS <span>·</span> HY2 <span>·</span> MASQUE</span><span>MASQUE 仅加入 Clash / Mihomo 订阅</span></div>
		<div class="clear-undo" id="clearUndo" hidden role="status"><span>节点列表已清空，尚未保存。</span><button class="btn" type="button" onclick="undoClear()">撤销清空</button></div>
		<details class="node-help"><summary>链接格式与使用说明</summary><div class="node-help-content">
			<p>支持 usque JSON 与 Clash / Stash YAML 文件导入。先调整参数并预览，点击“填入节点列表”后才会追加。</p>
			<p><strong>MASQUE</strong><code>masque://服务器:443?private-key=...&amp;public-key=...&amp;ip=172.16.0.2%2F32#名称</code>参数值使用 URL 编码；选择 Clash / Mihomo 订阅格式。</p>
			<p><strong>链式中转</strong><code>dialer-proxy:// 节点A名称,节点B名称#生成的节点名称</code>新增节点并保留 A；省略名称时使用 A名称-B地区码。仅处理 Clash / Mihomo 订阅。</p>
			<p><strong>Cloudflare 优选 IP</strong><code>cfip:// 节点或域名匹配 =&gt; 优选IP1#别名1, 优选IP2:端口#别名2</code>加 <code>replace:</code> 前缀可替换原节点，省略匹配条件则匹配全部 CDN 节点；Clash 与 Base64 / Loon 订阅均生效。</p>
		</div></details>
	</section>

	<div class="action-bar">
		<div class="save-summary"><span id="saveStatus" class="save-status" aria-live="polite">配置已加载</span><span class="save-hint">保存后，订阅配置即时生效</span></div>
		<button class="save-btn" id="saveBtn" onclick="saveData()">${pageIcon('save')}<span id="saveBtnText">保存所有配置</span></button>
	</div>
	<footer class="dashboard-footer"><span>${escapeHtml(FileName)}</span><span>一个入口，管理所有订阅</span></footer>
</div>


<dialog class="masque-import-dialog" id="masqueImportDialog" aria-labelledby="masqueImportTitle">
	<div class="masque-import-inner">
		<div class="masque-dialog-header">
			<div class="masque-title-group">
				<span class="masque-title-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m-4-4 4 4 4-4M5 15v4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4"/></svg></span>
				<div>
					<h3 id="masqueImportTitle">导入 MASQUE 配置</h3>
					<p class="form-desc">选择文件 → 调整参数 → 预览并填入</p>
				</div>
			</div>
			<div class="masque-header-actions">
				<span class="masque-client-badge">Clash / Mihomo</span>
				<button class="masque-icon-close" type="button" aria-label="关闭" onclick="closeMasqueImport()">×</button>
			</div>
		</div>
		<div class="masque-workspace">
		<section class="masque-settings" aria-label="导入文件和参数">
		<div class="masque-file-row">
			<button class="btn" type="button" onclick="document.getElementById('masqueFileInput').click()">选择配置文件</button>
			<div class="masque-file-meta">
				<span class="masque-file-name" id="masqueFileName">尚未选择文件</span>
				<span class="masque-file-types">usque JSON · Clash / Stash YAML · 最大 1 MiB</span>
			</div>
			<input type="file" id="masqueFileInput" accept=".json,.yaml,.yml,application/json,application/yaml,text/yaml" multiple hidden onchange="importMasqueFiles(this)" />
		</div>
		<p class="masque-import-status" id="masqueImportStatus" role="status" aria-live="polite">选择文件后，可调整参数并预览链接。</p>
		<div id="masqueImportControls" hidden>
			<h4 class="masque-section-heading"><span class="masque-section-number">01</span> 节点与连接</h4>
			<div class="masque-import-fields">
				<div class="form-group">
					<label class="form-label" for="masqueCandidate">选择文件中的节点 / 端点</label>
					<select class="input-select" id="masqueCandidate"></select>
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueName">节点名称</label>
					<input class="input-text" id="masqueName" value="WARP-MASQUE" />
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueServer">WARP 端点</label>
					<input class="input-text" id="masqueServer" autocomplete="off" />
				</div>
				<div class="form-group">
					<label class="form-label" for="masquePort">端口</label>
					<input class="input-text" id="masquePort" inputmode="numeric" />
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueNetwork">传输协议</label>
					<select class="input-select" id="masqueNetwork">
						<option value="quic">H3 / QUIC</option><option value="h2">H2</option><option value="h3-l4proxy">H3 L4 Proxy</option>
					</select>
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueMtu">MTU（可选）</label>
					<input class="input-text" id="masqueMtu" inputmode="numeric" placeholder="留空使用内核默认值" />
				</div>
			</div>
			<h4 class="masque-section-heading"><span class="masque-section-number">02</span> 隧道与解析</h4>
			<div class="masque-import-fields">
				<div class="form-group">
					<label class="form-label" for="masqueIp">IPv4 隧道地址</label>
					<input class="input-text" id="masqueIp" placeholder="172.16.0.2/32" />
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueIpv6">IPv6 隧道地址</label>
					<input class="input-text" id="masqueIpv6" placeholder="fd00::2/128" />
				</div>
				<div class="form-group">
					<div class="masque-option-heading">
						<label class="form-label" for="masqueSni">隧道 SNI</label>
						<label class="masque-include-toggle"><input type="checkbox" id="masqueUseSni" aria-label="写入 SNI" checked />写入链接</label>
					</div>
					<input class="input-text" id="masqueSni" value="maps.google.com" autocomplete="off" spellcheck="false" />
				</div>
				<div class="form-group">
					<div class="masque-option-heading">
						<label class="form-label" for="masqueDns">远程 DNS</label>
						<label class="masque-include-toggle"><input type="checkbox" id="masqueUseDns" aria-label="写入 DNS" checked />写入链接</label>
					</div>
					<input class="input-text" id="masqueDns" value="1.1.1.1" placeholder="多个地址用逗号分隔" autocomplete="off" spellcheck="false" />
				</div>
				<div class="form-group">
					<label class="form-label" for="masqueUdp">UDP 支持</label>
					<select class="input-select" id="masqueUdp"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select>
				</div>
				<div class="form-group">
					<span class="form-label">DNS 解析方式</span>
					<label class="masque-check-row"><input type="checkbox" id="masqueRemoteDnsResolve" checked />通过 MASQUE 隧道解析 DNS</label>
				</div>
				<p class="masque-field-help">远程 DNS 仅在开启隧道解析后生效。<a href="https://wiki.metacubex.one/config/proxies/masque/" target="_blank" rel="noopener noreferrer">参数文档 ↗</a></p>
			</div>
			<details class="masque-advanced">
				<summary>高级参数 · 证书、拥塞控制与出站</summary>
				<div class="masque-import-fields">
					<div class="form-group"><label class="form-label" for="masqueUri">CONNECT URI</label><input class="input-text" id="masqueUri" placeholder="使用内核默认 URI" /></div>
					<div class="form-group"><label class="form-label" for="masqueSkipCertVerify">跳过证书验证</label><select class="input-select" id="masqueSkipCertVerify"><option value="">保持默认</option><option value="false">验证证书</option><option value="true">跳过验证</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueHandshakeTimeout">握手超时（秒）</label><input class="input-text" id="masqueHandshakeTimeout" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueCongestionController">QUIC 拥塞控制</label><input class="input-text" id="masqueCongestionController" placeholder="bbr" /></div>
					<div class="form-group"><label class="form-label" for="masqueCwnd">初始拥塞窗口</label><input class="input-text" id="masqueCwnd" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueBbrProfile">BBR 配置</label><input class="input-text" id="masqueBbrProfile" placeholder="standard / conservative / aggressive" /></div>
					<h4 class="masque-section-heading masque-section-divider">协议栈与出站</h4>
					<div class="form-group"><label class="form-label" for="masqueIpStackMode">IP 协议栈</label><select class="input-select" id="masqueIpStackMode"><option value="">保持默认</option><option value="auto">auto</option><option value="mips">mips</option><option value="gvisor">gvisor</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueIpStackCongestionController">TCP 拥塞控制</label><select class="input-select" id="masqueIpStackCongestionController"><option value="">保持默认</option><option value="cubic">cubic</option><option value="reno">reno</option><option value="bbr">bbr</option><option value="bbr3">bbr3</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueDialerProxy">dialer-proxy</label><input class="input-text" id="masqueDialerProxy" /></div>
					<div class="form-group"><label class="form-label" for="masqueNameCertVerify">name-cert-verify</label><input class="input-text" id="masqueNameCertVerify" /></div>
					<div class="form-group"><label class="form-label" for="masqueIpVersion">IP 版本策略</label><select class="input-select" id="masqueIpVersion"><option value="">保持默认</option><option value="dual">dual</option><option value="ipv4">ipv4</option><option value="ipv6">ipv6</option><option value="ipv4-prefer">ipv4-prefer</option><option value="ipv6-prefer">ipv6-prefer</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueInterfaceName">网卡名称</label><input class="input-text" id="masqueInterfaceName" /></div>
					<div class="form-group"><label class="form-label" for="masqueRoutingMark">路由标记</label><input class="input-text" id="masqueRoutingMark" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueTfo">TFO</label><select class="input-select" id="masqueTfo"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueMptcp">MPTCP</label><select class="input-select" id="masqueMptcp"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<h4 class="masque-section-heading masque-section-divider">多路复用</h4>
					<div class="form-group"><label class="form-label" for="masqueSmuxEnabled">SMUX</label><select class="input-select" id="masqueSmuxEnabled"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxProtocol">SMUX 协议</label><select class="input-select" id="masqueSmuxProtocol"><option value="">保持默认</option><option value="smux">smux</option><option value="yamux">yamux</option><option value="h2mux">h2mux</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxMaxConnections">SMUX 最大连接数</label><input class="input-text" id="masqueSmuxMaxConnections" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxMinStreams">SMUX 最小流数</label><input class="input-text" id="masqueSmuxMinStreams" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxMaxStreams">SMUX 最大流数</label><input class="input-text" id="masqueSmuxMaxStreams" inputmode="numeric" /></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxStatistic">SMUX 连接统计</label><select class="input-select" id="masqueSmuxStatistic"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxOnlyTcp">SMUX 仅 TCP</label><select class="input-select" id="masqueSmuxOnlyTcp"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxPadding">SMUX 填充</label><select class="input-select" id="masqueSmuxPadding"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxBrutalEnabled">Brutal 带宽控制</label><select class="input-select" id="masqueSmuxBrutalEnabled"><option value="">保持默认</option><option value="true">启用</option><option value="false">禁用</option></select></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxBrutalUp">Brutal 上传</label><input class="input-text" id="masqueSmuxBrutalUp" placeholder="50 或 50 Mbps" /></div>
					<div class="form-group"><label class="form-label" for="masqueSmuxBrutalDown">Brutal 下载</label><input class="input-text" id="masqueSmuxBrutalDown" placeholder="100 或 100 Mbps" /></div>
				</div>
			</details>
		</div>
		<div class="masque-empty-state"><strong>从一个配置文件开始</strong><p>导入后选择节点，即可编辑 SNI、DNS、传输协议及其他参数。</p></div>
		</section>
		<aside class="masque-preview-panel" aria-label="文件和链接预览">
			<div>
				<div class="masque-preview-heading"><h4>配置预览</h4><span>实时更新</span></div>
				<p class="form-desc">参数调整后，下方链接会同步更新。</p>
			</div>
			<details class="masque-source-card" id="masqueSourceSection" open hidden><summary>原文件预览</summary><pre class="masque-import-source" id="masqueSourcePreview"></pre></details>
			<div class="masque-link-card">
				<label class="form-label" for="masqueLinkPreview"><span class="masque-code-dot" aria-hidden="true"></span> masque:// 链接预览</label>
				<textarea class="masque-link-preview" id="masqueLinkPreview" readonly spellcheck="false" placeholder="选择配置文件后，在这里预览生成的 masque:// 链接。" aria-describedby="masqueLinkStatus"></textarea>
				<p class="masque-link-warning" id="masqueLinkStatus" role="status" aria-live="polite">等待导入配置文件。</p>
			</div>
			<div class="masque-preview-note"><strong>确认参数后，再手动填入</strong>生成的链接包含连接密钥，仅用于自己的订阅配置。</div>
		</aside>
		</div>
		<div class="masque-dialog-footer">
			<p class="masque-footer-note"><strong>点击填入后，链接才会加入节点列表</strong>返回页面点击“保存所有配置”后生效</p>
			<div class="masque-dialog-actions">
				<button class="btn" type="button" onclick="closeMasqueImport()">取消</button>
				<button class="btn" id="masqueCopyBtn" type="button" onclick="copyMasqueLink()" disabled>复制链接</button>
				<button class="save-btn" id="masqueFillBtn" type="button" onclick="insertMasqueLink()" disabled>填入节点列表 <span aria-hidden="true">↗</span></button>
			</div>
		</div>
	</div>
</dialog>

<!-- QR Code: native dialog -->
<dialog class="qr-dialog" id="qrModal" aria-labelledby="qrTitle" onclick="if (event.target === this) closeQr()">
	<div class="qr-panel">
		<h3 class="modal-title" id="qrTitle">二维码订阅</h3>
		<div class="qr-wrapper">
			<div id="qrcode"></div>
		</div>
		<p class="qr-hint" id="qrHint">使用手机客户端扫码可快速导入订阅</p>
		<button class="modal-close" onclick="closeQr()">关闭</button>
	</div>
</dialog>

<!-- Toast -->
<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script src="https://cdn.jsdelivr.net/npm/@keeex/qrcodejs-kx@1.0.2/qrcode.min.js"></script>
<script>
let qrcodeInstance = null;

function switchTab(tab, event) {
	const activePanelId = 'tab-' + tab;
	document.querySelectorAll('.tab-btn').forEach(button => {
		const active = button.getAttribute('aria-controls') === activePanelId;
		button.classList.toggle('active', active);
		button.setAttribute('aria-selected', String(active));
		button.setAttribute('tabindex', active ? '0' : '-1');
	});
	document.querySelectorAll('.tab-panel').forEach(panel => {
		panel.hidden = panel.id !== activePanelId;
	});
}

document.querySelector('.tab-nav').addEventListener('keydown', event => {
	const tabs = Array.from(document.querySelectorAll('.tab-btn'));
	const currentIndex = tabs.indexOf(event.target.closest('.tab-btn'));
	if (currentIndex < 0) return;
	let nextIndex = currentIndex;
	if (event.key === 'ArrowRight' || event.key === 'ArrowDown') nextIndex = (currentIndex + 1) % tabs.length;
	else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') nextIndex = (currentIndex + tabs.length - 1) % tabs.length;
	else if (event.key === 'Home') nextIndex = 0;
	else if (event.key === 'End') nextIndex = tabs.length - 1;
	else return;
	event.preventDefault();
	const nextTab = tabs[nextIndex];
	switchTab(nextTab.getAttribute('aria-controls').replace('tab-', ''));
	nextTab.focus();
});

let toastTimer = 0;
function showToast(msg, duration = 4000) {
	const t = document.getElementById('toast');
	t.textContent = msg;
	t.classList.add('show');
	clearTimeout(toastTimer);
	toastTimer = setTimeout(() => t.classList.remove('show'), duration);
}

async function copyText(text) {
	if (navigator.clipboard && window.isSecureContext) {
		try {
			await navigator.clipboard.writeText(text);
			showToast('✅ 已复制到剪贴板');
			return true;
		} catch {}
	}
	return fallbackCopy(text);
}

function fallbackCopy(text) {
	const ta = document.createElement('textarea');
	ta.value = text;
	ta.readOnly = true;
	ta.style.cssText = 'position:fixed;left:-9999px;top:0;';
	const container = document.querySelector('dialog[open]') || document.body;
	const previousFocus = document.activeElement;
	container.appendChild(ta);
	ta.select();
	let copied = false;
	try { copied = document.execCommand('copy'); }
	catch {}
	finally { ta.remove(); if (previousFocus) previousFocus.focus({ preventScroll: true }); }
	showToast(copied ? '✅ 已复制到剪贴板' : '复制失败，请选中链接手动复制');
	return copied;
}

let qrTrigger = null;
function showQr(title, text) {
	const dialog = document.getElementById('qrModal');
	const container = document.getElementById('qrcode');
	const hint = document.getElementById('qrHint');
	qrTrigger = document.activeElement;
	document.getElementById('qrTitle').textContent = title;
	container.innerHTML = '';
	hint.className = 'qr-hint';
	hint.textContent = '使用手机客户端扫码可快速导入订阅';
	try {
		qrcodeInstance = new QRCode(container, {
			text: text,
			width: 200,
			height: 200,
			colorDark: "#000000",
			colorLight: "#ffffff",
			correctLevel: QRCode.CorrectLevel.M
		});
	} catch {
		hint.className = 'qr-hint qr-error';
		hint.textContent = '二维码组件加载失败，请使用「复制链接」手动导入。';
	}
	dialog.showModal();
}

function closeQr() {
	const dialog = document.getElementById('qrModal');
	if (dialog.open) dialog.close();
}

document.getElementById('qrModal').addEventListener('close', () => {
	if (qrTrigger && document.contains(qrTrigger)) qrTrigger.focus({ preventScroll: true });
});

function applyPreset(val) {
	if (val) {
		document.getElementById('subConfigInput').value = val;
		markDirty();
		showToast('已加载预设规则配置');
	}
}

function applyOverridePreset(val) {
	document.getElementById('overrideInput').value = val === 'none' ? '' : val;
	markDirty();
	showToast(val && val !== 'none' ? '已加载预设覆写配置' : '已选择禁用覆写');
}

function updateStats() {
	const text = document.getElementById('content').value;
	const lines = text.split('\\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
	const nodeLines = lines.filter(l => {
		const lower = l.toLowerCase();
		return !lower.startsWith('dialer-proxy://') && !lower.startsWith('cfip://');
	});
	document.getElementById('nodeCount').textContent = nodeLines.length + ' 条节点 / 订阅';
	document.getElementById('charCount').textContent = text.length + ' 字符';
}

let masqueImportLinks = [];
let masqueImportSources = [];
let masqueImportRevision = 0;
const MASQUE_DIALOG_SCHEMA = ${JSON.stringify(MASQUE_FIELDS)};

const MASQUE_DIALOG_FIELDS = [
	['masqueIp', 'ip'], ['masqueIpv6', 'ipv6'], ['masqueMtu', 'mtu'], ['masqueUdp', 'udp'],
	['masqueUri', 'uri'], ['masqueSkipCertVerify', 'skip-cert-verify'],
	['masqueHandshakeTimeout', 'handshake-timeout'], ['masqueCongestionController', 'congestion-controller'],
	['masqueCwnd', 'cwnd'], ['masqueBbrProfile', 'bbr-profile'],
	['masqueIpStackMode', 'ip-stack.mode'], ['masqueIpStackCongestionController', 'ip-stack.congestion-controller'],
	['masqueDialerProxy', 'dialer-proxy'], ['masqueNameCertVerify', 'name-cert-verify'],
	['masqueIpVersion', 'ip-version'], ['masqueInterfaceName', 'interface-name'], ['masqueRoutingMark', 'routing-mark'],
	['masqueTfo', 'tfo'], ['masqueMptcp', 'mptcp'], ['masqueSmuxEnabled', 'smux.enabled'],
	['masqueSmuxProtocol', 'smux.protocol'], ['masqueSmuxMaxConnections', 'smux.max-connections'],
	['masqueSmuxMinStreams', 'smux.min-streams'], ['masqueSmuxMaxStreams', 'smux.max-streams'],
	['masqueSmuxStatistic', 'smux.statistic'], ['masqueSmuxOnlyTcp', 'smux.only-tcp'],
	['masqueSmuxPadding', 'smux.padding'], ['masqueSmuxBrutalEnabled', 'smux.brutal-opts.enabled'],
	['masqueSmuxBrutalUp', 'smux.brutal-opts.up'], ['masqueSmuxBrutalDown', 'smux.brutal-opts.down']
];

function openMasqueImport() {
	document.getElementById('masqueImportDialog').showModal();
}

function closeMasqueImport() {
	resetMasqueImport();
	document.getElementById('masqueImportDialog').close();
}

function resetMasqueImport() {
	masqueImportRevision++;
	masqueImportLinks = [];
	masqueImportSources = [];
	document.getElementById('masqueImportControls').hidden = true;
	document.getElementById('masqueSourceSection').hidden = true;
	document.getElementById('masqueSourcePreview').textContent = '';
	document.getElementById('masqueFileName').textContent = '尚未选择文件';
	document.getElementById('masqueLinkPreview').value = '';
	document.getElementById('masqueFillBtn').disabled = true;
	document.getElementById('masqueCopyBtn').disabled = true;
	document.getElementById('masqueLinkStatus').className = 'masque-link-warning';
	document.getElementById('masqueLinkStatus').textContent = '等待导入配置文件。';
	document.getElementById('masqueImportBtn').disabled = false;
	document.getElementById('masqueImportStatus').textContent = '选择文件后，可调整参数并预览链接。';
}

document.getElementById('masqueImportDialog').addEventListener('cancel', resetMasqueImport);

function maskMasqueFilePreview(content) {
	try {
		const data = JSON.parse(content.replace(/^\\uFEFF/, ''));
		return JSON.stringify(data, (key, value) => /^(?:private_key|endpoint_pub_key|private-key|public-key)$/i.test(key) ? '••••••（已隐藏）' : value, 2);
	} catch {
		let secretIndent = -1;
		return content.split('\\n').map(line => {
			const indent = line.match(/^ */)[0].length;
			if (secretIndent >= 0 && line.trim() && indent > secretIndent) return ' '.repeat(indent) + '••••••';
			if (line.trim()) secretIndent = -1;
			if (/^\\s*(?:-\\s*)?["']?(?:private-key|public-key|private_key|endpoint_pub_key)["']?\\s*:/.test(line)) {
				secretIndent = indent;
				return line.replace(/(:).*/, '$1 "••••••（已隐藏）"');
			}
			return line.replace(/([,{]\\s*["']?(?:private-key|public-key|private_key|endpoint_pub_key)["']?\\s*:\\s*)(?:"[^"]*"|'[^']*'|[^,}]+)/gi, '$1"••••••（已隐藏）"');
		}).join('\\n');
	}
}

async function importMasqueFiles(input) {
	const files = Array.from(input.files || []);
	if (!files.length) return;
	resetMasqueImport();
	const revision = masqueImportRevision;
	const button = document.getElementById('masqueImportBtn');
	const status = document.getElementById('masqueImportStatus');
	button.disabled = true;
	status.textContent = '正在解析 MASQUE 文件...';
	try {
		const errors = [];
		for (const file of files) {
			try {
				if (file.size > 1048576) throw new Error('文件不能超过 1 MiB');
				const content = await file.text();
				if (revision !== masqueImportRevision) return;
				const endpoint = new URL(window.location.href);
				endpoint.searchParams.set('import', 'masque');
				const response = await fetch(endpoint.href, {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ filename: file.name, content })
				});
				if (!response.headers.get('Content-Type')?.includes('application/json')) throw new Error('导入失败，请刷新管理页面后重试');
				const result = await response.json();
				if (revision !== masqueImportRevision) return;
				if (!response.ok) throw new Error(result.error || '解析失败');
				const source = { filename: file.name, preview: maskMasqueFilePreview(content) };
				masqueImportLinks.push(...result.links);
				masqueImportSources.push(...result.links.map(() => source));
			} catch (error) {
				if (revision !== masqueImportRevision) return;
				errors.push(file.name + '：' + error.message);
			}
		}
		if (!masqueImportLinks.length) throw new Error(errors.join('；') || '未找到有效 MASQUE 节点');
		document.getElementById('masqueImportControls').hidden = false;
		const select = document.getElementById('masqueCandidate');
		select.replaceChildren();
		masqueImportLinks.forEach((link, index) => {
			const url = new URL(link);
			let name = url.hash.slice(1);
			try { name = decodeURIComponent(name); } catch {}
			const network = url.searchParams.get('network') || 'quic';
			const option = document.createElement('option');
			option.value = String(index);
			option.textContent = name + ' · ' + network.toUpperCase() + ' · ' + url.hostname + (files.length > 1 ? ' · ' + masqueImportSources[index].filename : '');
			select.appendChild(option);
		});
		select.value = '0';
		select.onchange = () => loadMasqueCandidate();
		for (const id of MASQUE_DIALOG_FIELDS.map(([id]) => id).concat(['masqueName', 'masqueServer', 'masquePort', 'masqueNetwork', 'masqueSni', 'masqueDns', 'masqueUseSni', 'masqueUseDns', 'masqueRemoteDnsResolve'])) {
			const field = document.getElementById(id);
			field.oninput = updateMasqueLinkPreview;
			field.onchange = updateMasqueLinkPreview;
		}
		loadMasqueCandidate();
		status.textContent = '已解析 ' + masqueImportLinks.length + ' 个节点 · 可切换端点并调整参数' + (errors.length ? '。' + errors.join('；') : '');
	} catch (error) {
		if (revision === masqueImportRevision) status.textContent = error.message;
	} finally {
		if (revision === masqueImportRevision) button.disabled = false;
		input.value = '';
	}
}

function loadMasqueCandidate() {
	const index = Number(document.getElementById('masqueCandidate').value);
	const uri = masqueImportLinks[index];
	if (!uri) return;
	document.getElementById('masqueFileName').textContent = masqueImportSources[index].filename;
	document.getElementById('masqueSourcePreview').textContent = masqueImportSources[index].preview;
	document.getElementById('masqueSourceSection').hidden = false;
	const url = new URL(uri);
	const params = url.searchParams;
	let name = url.hash.slice(1);
	try { name = decodeURIComponent(name); } catch {}
	document.getElementById('masqueName').value = name || 'WARP-MASQUE';
	document.getElementById('masqueServer').value = url.hostname.replace(/^\\[|\\]$/g, '');
	document.getElementById('masquePort').value = url.port || '443';
	let network = params.get('network') || 'quic';
	if (network.toLowerCase() === 'h3') network = 'quic';
	document.getElementById('masqueNetwork').value = network;
	document.getElementById('masqueUseSni').checked = true;
	document.getElementById('masqueSni').value = params.get('sni') || 'maps.google.com';
	document.getElementById('masqueUseDns').checked = true;
	document.getElementById('masqueDns').value = params.getAll('dns').join(', ') || '1.1.1.1';
	const remoteDns = params.get('remote-dns-resolve');
	document.getElementById('masqueRemoteDnsResolve').checked = remoteDns === null || remoteDns === 'true' || remoteDns === '1';
	for (const [id, field] of MASQUE_DIALOG_FIELDS) document.getElementById(id).value = params.get(field) || '';
	updateMasqueLinkPreview();
}

function updateMasqueLinkPreview() {
	const preview = document.getElementById('masqueLinkPreview');
	const status = document.getElementById('masqueLinkStatus');
	const button = document.getElementById('masqueFillBtn');
	const copyButton = document.getElementById('masqueCopyBtn');
	const uri = masqueImportLinks[Number(document.getElementById('masqueCandidate').value)];
	if (!uri) { preview.value = ''; button.disabled = true; copyButton.disabled = true; return; }
	try {
		let url = new URL(uri);
		const server = document.getElementById('masqueServer').value.trim().replace(/^\\[|\\]$/g, '');
		const portText = document.getElementById('masquePort').value.trim();
		const port = Number(portText);
		if (!server || /[\\s/?#@]/.test(server) || !/^[0-9]+$/.test(portText) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('请填写有效的 WARP 端点和 1–65535 端口。');
		const authority = (server.includes(':') ? '[' + server + ']' : server) + ':' + port;
		new URL('https://' + authority);
		url = new URL('masque://' + authority + url.search);
		const name = document.getElementById('masqueName').value.trim();
		url.hash = name ? encodeURIComponent(name) : '';
		for (const field of MASQUE_DIALOG_FIELDS.map(([, field]) => field).concat(['network', 'sni', 'dns', 'remote-dns-resolve'])) url.searchParams.delete(field);
		url.searchParams.set('network', document.getElementById('masqueNetwork').value || 'quic');
		const useSni = document.getElementById('masqueUseSni').checked;
		const useDns = document.getElementById('masqueUseDns').checked;
		document.getElementById('masqueSni').disabled = !useSni;
		document.getElementById('masqueDns').disabled = !useDns;
		if (useSni) {
			const sni = document.getElementById('masqueSni').value.trim();
			if (sni && /[\\s/:?#@]/.test(sni)) throw new Error('SNI 请填写域名，不包含协议或路径。');
			if (sni) url.searchParams.set('sni', sni);
		}
		url.searchParams.set('remote-dns-resolve', document.getElementById('masqueRemoteDnsResolve').checked ? 'true' : 'false');
		if (useDns) {
			for (const dns of document.getElementById('masqueDns').value.split(/[,\\n]/).map(item => item.trim()).filter(Boolean)) {
				if (/\\s/.test(dns)) throw new Error('DNS 地址中不能包含空格，多个地址请用逗号分隔。');
				url.searchParams.append('dns', dns);
			}
		}
		for (const [id, field] of MASQUE_DIALOG_FIELDS) {
			const value = document.getElementById(id).value.trim();
			if (value) url.searchParams.set(field, value);
		}
		for (const [field, , kind] of MASQUE_DIALOG_SCHEMA) {
			if (kind !== 'integer' || !url.searchParams.has(field)) continue;
			const value = url.searchParams.get(field);
			if (!/^[0-9]+$/.test(value) || !Number.isSafeInteger(Number(value)) || (field === 'mtu' && Number(value) === 0)) throw new Error(field + ' 请填写有效的非负整数' + (field === 'mtu' ? '（MTU 不能为 0）' : '') + '。');
		}
		for (const [field, family, maxPrefix] of [['ip', 4, 32], ['ipv6', 6, 128]]) {
			const value = url.searchParams.get(field);
			if (!value) continue;
			const parts = value.split('/');
			const address = parts[0];
			const prefix = parts[1];
			let valid = parts.length <= 2 && (prefix === undefined || (/^[0-9]+$/.test(prefix) && Number(prefix) <= maxPrefix));
			if (family === 4) valid = valid && address.split('.').length === 4 && address.split('.').every(part => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) < 256);
			else { try { valid = valid && address.includes(':') && new URL('https://[' + address + ']').hostname.startsWith('['); } catch { valid = false; } }
			if (!valid) throw new Error(field + ' 请填写有效的 IPv' + family + ' 隧道地址。');
			if (prefix === undefined) url.searchParams.set(field, address + '/' + maxPrefix);
		}
		if (url.searchParams.get('network') !== 'h3-l4proxy' && !url.searchParams.get('ip') && !url.searchParams.get('ipv6')) throw new Error('QUIC / H2 至少需要一个 IPv4 或 IPv6 隧道地址。');
		if (!url.searchParams.get('private-key') || !url.searchParams.get('public-key')) throw new Error('文件中缺少 MASQUE 私钥或服务器公钥。');
		if (document.getElementById('masqueNetwork').value === 'h3-l4proxy' && url.searchParams.get('udp') === 'true') throw new Error('H3 L4 Proxy 不支持 UDP，请禁用 UDP 或保持默认。');
		preview.value = url.toString();
		status.className = 'masque-link-warning is-ready';
		status.textContent = '链接已生成，确认后点击“填入节点列表”。';
		button.disabled = false;
		copyButton.disabled = false;
	} catch (error) {
		preview.value = '';
		status.className = 'masque-link-warning is-error';
		status.textContent = error.message;
		button.disabled = true;
		copyButton.disabled = true;
	}
}

async function copyMasqueLink() {
	const preview = document.getElementById('masqueLinkPreview');
	const link = preview.value;
	if (!link || document.getElementById('masqueCopyBtn').disabled) return;
	const copied = await copyText(link);
	if (preview.value !== link) return;
	const status = document.getElementById('masqueLinkStatus');
	status.className = 'masque-link-warning ' + (copied ? 'is-ready' : 'is-error');
	status.textContent = copied ? '链接已复制。点击“填入节点列表”可继续导入。' : '复制失败，请选中上方链接手动复制。';
}

function insertMasqueLink() {
	updateMasqueLinkPreview();
	if (document.getElementById('masqueFillBtn').disabled) return;
	const link = document.getElementById('masqueLinkPreview').value;
	if (!link) return;
	const editor = document.getElementById('content');
	if (editor.value.split('\\n').some(line => line.trim() === link)) { showToast('该 MASQUE 链接已在节点列表中'); return; }
	editor.value += (editor.value && !editor.value.endsWith('\\n') ? '\\n' : '') + link;
	markDirty();
	updateStats();
	closeMasqueImport();
	showToast('MASQUE 链接已填入，点击“保存所有配置”后生效');
}

function formatDeduplicate() {
	const ta = document.getElementById('content');
	const lines = ta.value.split('\\n').map(l => l.trim()).filter(Boolean);
	const unique = Array.from(new Set(lines));
	const removed = lines.length - unique.length;
	const formatted = unique.join('\\n');
	if (formatted !== ta.value) {
		ta.value = formatted;
		markDirty();
	}
	updateStats();
	showToast(removed > 0 ? '✨ 已去除 ' + removed + ' 个重复项' : '✨ 无重复项');
}

let clearedEditorValue = null;
function clearEditor() {
	const editor = document.getElementById('content');
	if (!editor.value) return;
	clearedEditorValue = editor.value;
	editor.value = '';
	markDirty();
	updateStats();
	document.getElementById('clearUndo').hidden = false;
}

function undoClear() {
	if (clearedEditorValue === null) return;
	document.getElementById('content').value = clearedEditorValue;
	clearedEditorValue = null;
	document.getElementById('clearUndo').hidden = true;
	markDirty();
	updateStats();
	showToast('已恢复节点列表，保存后生效');
}

document.getElementById('content').addEventListener('input', () => {
	clearedEditorValue = null;
	document.getElementById('clearUndo').hidden = true;
});

function onGhProxySelectChange(val) {
	const customGroup = document.getElementById('customGhProxyGroup');
	const input = document.getElementById('ghProxyInput');
	const badge = document.getElementById('ghProxyBadge');
	if (val === 'custom') {
		customGroup.style.display = 'block';
		badge.textContent = '● 自定义代理';
		badge.className = 'badge badge-primary';
	} else {
		customGroup.style.display = 'none';
		input.value = val;
		if (val === 'worker') {
			badge.textContent = '● 多源容灾保护';
			badge.className = 'badge badge-success';
		} else if (val === 'direct') {
			badge.textContent = '● 直连模式';
			badge.className = 'badge';
		} else {
			badge.textContent = '● 镜像加速';
			badge.className = 'badge badge-primary';
		}
	}
}

(function initGhProxy() {
	const current = ${serializeForScript(currentGhProxy)};
	const select = document.getElementById('ghProxySelect');
	const input = document.getElementById('ghProxyInput');
	input.value = current;
	let matched = false;
	for (let opt of select.options) {
		if (opt.value === current) {
			select.value = current;
			matched = true;
			break;
		}
	}
	if (!matched) {
		select.value = 'custom';
		document.getElementById('customGhProxyGroup').style.display = 'block';
	}
	onGhProxySelectChange(select.value);
})();

let editRevision = 0;
let savedRevision = 0;
window.addEventListener('beforeunload', event => {
	if (editRevision === savedRevision) return;
	event.preventDefault();
	event.returnValue = true;
});
function markDirty() {
	editRevision++;
	const statusElem = document.getElementById('saveStatus');
	statusElem.textContent = '● 有未保存的更改';
	statusElem.className = 'save-status is-dirty';
}

['content', 'subConfigInput', 'ghProxyInput', 'overrideInput'].forEach(id => {
	document.getElementById(id).addEventListener('input', markDirty);
});
document.getElementById('ghProxySelect').addEventListener('change', markDirty);

function saveData() {
	const btn = document.getElementById('saveBtn');
	const btnText = document.getElementById('saveBtnText');
	const statusElem = document.getElementById('saveStatus');
	const linkVal = document.getElementById('content').value;
	const subConfigVal = document.getElementById('subConfigInput').value.trim();
	const ghProxyVal = document.getElementById('ghProxyInput').value.trim() || 'worker';
	const overrideVal = document.getElementById('overrideInput').value.trim();
	const submittedRevision = editRevision;

	btn.disabled = true;
	btnText.textContent = '保存中…';
	statusElem.textContent = '';
	statusElem.className = 'save-status';

	const payload = {
		link: linkVal,
		subConfig: subConfigVal,
		ghProxy: ghProxyVal,
		override: overrideVal
	};

	fetch(window.location.href, {
		method: 'POST',
		body: JSON.stringify(payload),
		headers: { 'Content-Type': 'application/json' }
	}).then(async res => {
		if (res.ok && (await res.text()) === '保存成功') {
			savedRevision = submittedRevision;
			clearedEditorValue = null;
			document.getElementById('clearUndo').hidden = true;
			showToast('配置已保存，可在客户端更新订阅');
			if (editRevision === submittedRevision) {
				statusElem.textContent = '✓ 已保存 (' + new Date().toLocaleTimeString() + ')';
				statusElem.className = 'save-status is-success';
			} else {
				statusElem.textContent = '● 保存完成，但仍有未保存的更改';
				statusElem.className = 'save-status is-dirty';
			}
		} else {
			throw new Error(res.ok
				? '保存状态未确认，配置可能未写入；请刷新管理页核对后再试'
				: '未能写入 KV（HTTP ' + res.status + '），请检查 TOKEN 与 KV 绑定后重试');
		}
	}).catch(err => {
		showToast('❌ ' + err.message);
		statusElem.textContent = '❌ ' + err.message;
		statusElem.className = 'save-status is-error';
	}).finally(() => {
		btn.disabled = false;
		btnText.textContent = '保存所有配置';
	});
}

// 初始化统计
updateStats();
</script>
</body>
</html>`;

	return new Response(html, {
		headers: {
			"Content-Type": "text/html;charset=utf-8", "Cache-Control": "no-store",
			"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"
		}
	});
}
