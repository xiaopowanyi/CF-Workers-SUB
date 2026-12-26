# CF-Workers-SUB

**部署在 Cloudflare Workers / Pages 上的订阅汇聚与转换工具。**

将自建节点和多个远程订阅合并为一个入口，生成 Clash / Mihomo YAML 或 Base64 订阅。节点解析、去重、策略组生成和 YAML 覆写在自己的 Worker 内完成，无需额外部署订阅转换服务。

[快速部署](#快速部署) · [日常使用](#日常使用) · [MASQUE](#masque) · [规则与覆写](#规则与覆写) · [环境变量](#环境变量) · [常见问题](#常见问题)

## 功能概览

- **多来源汇聚**：接收节点链接、远程明文订阅、Base64 订阅，以及远程 Clash YAML 的 `proxies`。
- **两种输出格式**：自动识别客户端，也可通过参数固定输出 Clash / Mihomo 或 Base64。
- **Web 管理**：编辑节点、切换规则预设、设置下载方式和 YAML 覆写，提供复制链接、二维码及 Clash 导入入口，适配桌面与手机。
- **MASQUE 导入**：读取 usque JSON、Clash / Stash YAML，调整参数并预览 `masque://` 链接，确认后手动填入。
- **规则与覆写**：支持 INI 规则配置、规则下载中继、镜像容灾，以及 `+rules`、`rules+`、`key!` 等合并操作。
- **节点扩展**：支持 `dialer-proxy://` 链式中转和 `cfip://` Cloudflare 优选 IP 扩展；去重时区分连接参数。

| 协议 / 功能 | Clash / Mihomo 输出 | Base64 输出 |
| --- | --- | --- |
| VLESS、VMess、Trojan、SS、SSR、Hysteria 2、TUIC | 支持 | 支持 |
| MASQUE | 支持，需要内核支持 | 自动排除 |
| 规则集、策略组、YAML 覆写 | 支持 | — |
| `dialer-proxy://` 指令 | 支持 | 忽略 |
| `cfip://` 指令 | 支持 | 支持 |

客户端能否使用某个节点，取决于其内核和版本。远程 YAML 会提取已实现字段映射的节点配置；其中的策略组、规则等内容通过本项目的规则配置与覆写单独管理。

## 界面预览

新版管理页将订阅入口、配置项和节点编辑区集中展示，底部固定保存操作。

![订阅管理页，使用演示配置](docs/images/dashboard.jpg)

<details>
<summary>查看 MASQUE 导入弹窗</summary>

选择文件后，左侧调整节点与隧道参数，右侧查看原文件和实时生成的链接。点击“填入节点列表”才会追加。

![MASQUE 导入弹窗，使用演示配置和演示密钥](docs/images/masque-import.jpg)

</details>

## 快速部署

### Cloudflare Workers（推荐）

1. 在 Cloudflare 控制台创建 Worker，将 [_worker.js](./_worker.js) 完整粘贴到代码编辑器，保存并部署。
2. 在 Worker 的变量与机密中添加 `TOKEN`，使用随机长字符串作为管理员凭证。
3. 创建 KV 命名空间，在 Worker 的绑定中添加 KV，**绑定名称必须为 `KV`**。
4. 使用浏览器打开 `https://你的域名/{TOKEN}`，将 `{TOKEN}` 替换为实际令牌。
5. 在“节点与订阅”中每行填写一个节点或远程订阅地址，点击“保存所有配置”，再复制适合客户端的订阅链接。

KV 用于保存管理页配置。也可省略 KV，在环境变量 `LINK`、`LINKSUB` 中设置来源；这种方式通过环境变量维护配置。

> 首次使用时请配置自己的节点来源。当前代码在来源尚未配置时会使用内置远程订阅；在管理页主动清空并保存后，会保留空列表。内置来源与默认规则见[配置来源与优先级](#配置来源与优先级)。

### Cloudflare Pages

1. Fork 本仓库，在 Cloudflare Pages 中连接该仓库。
2. 构建设置选择无框架，构建命令留空，构建输出目录设为 `.`，使项目根目录的 `_worker.js` 作为高级模式入口。
3. 在运行环境中设置 `TOKEN`，按需绑定名称为 `KV` 的 KV 命名空间。
4. 部署后访问 `https://你的项目.pages.dev/{TOKEN}`，后续操作与 Workers 相同。修改变量或绑定后重新部署以应用设置。

本仓库提供 [wrangler.toml](./wrangler.toml)，使用 Wrangler 部署时，请替换其中注释示例的 KV ID，并单独配置 `TOKEN`。

## 日常使用

### 管理页

绑定 KV 后，使用浏览器直接访问管理员地址 `/{TOKEN}`，保留无查询参数的入口即可打开管理页。

1. **添加来源**：在编辑区每行填写一个节点链接或 HTTP / HTTPS 订阅地址，`#` 开头的整行可作为注释。
2. **调整配置**：选择规则预设、下载方式和 YAML 覆写；按需使用去重整理或 MASQUE 文件导入。
3. **保存并更新**：点击“保存所有配置”，然后在客户端更新订阅。

编辑、导入和“填入节点列表”都会先保留在页面中，点击“保存所有配置”后才写入 KV。分流规则和覆写框都可以粘贴链接或多行文本。保存期间继续编辑的内容仍需再次保存。

节点来源示例，替换域名、凭证和订阅地址后使用：

```text
# 自建节点
vless://YOUR_UUID@node.example.com:443?security=tls&type=ws&sni=node.example.com&host=node.example.com&path=%2Fws#My-VLESS
trojan://YOUR_PASSWORD@trojan.example.com:443?sni=trojan.example.com#My-Trojan

# 远程订阅
https://subscription.example.com/your-subscription
```

### 客户端订阅

以下 `{TOKEN}` 可替换为管理员令牌或访客令牌。管理员链接具备配置编辑权限；分享订阅时，使用管理页“访客”页签下的链接。

| 用途 | 地址 |
| --- | --- |
| 自动识别客户端 | `https://你的域名/{TOKEN}` |
| Clash / Mihomo | `https://你的域名/{TOKEN}?clash` |
| Base64 通用订阅 | `https://你的域名/{TOKEN}?b64` |
| 临时指定 INI 规则 | `https://你的域名/{TOKEN}?clash&config=编码后的规则URL` |
| 临时指定 YAML 覆写 | `https://你的域名/{TOKEN}?clash&override=编码后的覆写URL` |
| 本次禁用覆写 | `https://你的域名/{TOKEN}?clash&override=none` |
| 请求刷新规则与覆写缓存 | `https://你的域名/{TOKEN}?clash&flush=1` |

`?meta`、`?mihomo` 等同于 `?clash`，`?base64` 等同于 `?b64`，`ov` 是 `override` 的简写。查询参数仅影响当前请求，不会保存到管理页配置。

自动识别会根据客户端 User-Agent 选择格式。客户端识别不符合预期时，直接使用 `?clash` 或 `?b64`。嵌套的规则 / 覆写 URL 应整体编码，尤其是其中的 `&`、`#`；可用 `URL.searchParams.set()` 生成参数。

## MASQUE

**MASQUE 仅加入 Clash / Mihomo 输出。** 使用支持 MASQUE 的 Mihomo 内核，并选择 `?clash` 订阅；Base64 输出会排除 MASQUE，保留其他协议节点。

### 从文件导入

1. 点击管理页的“导入 MASQUE 文件”。
2. 选择 usque 导出的 `.json`，或包含 MASQUE 节点的 Clash / Stash `.yaml`、`.yml` 文件。支持多选，单个文件最大 **1 MiB**。
3. 切换文件中的节点 / 端点，调整服务器、端口、传输协议、MTU、隧道地址、SNI、DNS 及高级参数。
4. 查看原文件预览和生成的 `masque://` 链接；可复制链接，或点击“填入节点列表”。
5. 返回管理页，点击“保存所有配置”。取消或关闭弹窗会放弃本次预览。

| 导入格式 | 处理方式 |
| --- | --- |
| usque JSON | 读取 `private_key`、`endpoint_pub_key`、`ipv4`、`ipv6`；按实际存在的 `endpoint_v4`、`endpoint_v6`、`endpoint_h2_v4`、`endpoint_h2_v6` 分别生成 QUIC / H2 节点。清理密钥 PEM 头尾与空白，UDP 默认启用。 |
| Clash / Stash YAML | 提取 `proxies` 中的 `type: masque` 节点，保留已支持的专用参数和嵌套设置；Stash 的 `network: h3` 转换为 Mihomo 的 `network: quic`。 |

usque 端点可直接带端口，例如 `192.0.2.1:8443` 或 `[2001:db8::1]:8443`。导入时优先使用端点自带的端口，其次使用 JSON 的 `port` 字段，均未提供时使用 `443`。不带方括号的 IPv6 会按完整地址读取。

文件已有的 SNI、DNS 会回填；未提供时，弹窗预填 `maps.google.com` 和 `1.1.1.1`，可修改或取消写入。`dns` 需要开启 `remote-dns-resolve` 才会生效。原文件预览隐藏密钥，生成的链接包含连接密钥，应按订阅凭证保管。

### 手动生成链接

`masque://` 是**本项目约定的汇聚输入格式**。可直接写入节点列表或 `LINK`，也可由远程明文、Base64、Clash YAML 订阅汇聚得到；客户端通过生成的 Mihomo YAML 使用节点。

使用 `URLSearchParams` 构造链接，避免密钥中的 `+`、`/`、`=` 被错误解析：

```javascript
const params = new URLSearchParams({
  'private-key': '替换为客户端的Base64 ECDSA私钥',
  'public-key': '替换为服务器的Base64 ECDSA公钥',
  ip: '172.16.0.2/32',
  network: 'quic',
  udp: 'true'
});
const link = 'masque://masque.example.com:443?' + params.toString()
  + '#' + encodeURIComponent('My-MASQUE');
console.log(link);
```

服务器和端口必须显式填写；IPv6 服务器使用 `[IPv6]:端口`。QUIC / H2 至少提供 `ip`、`ipv6` 中的一项；`h3-l4proxy` 不支持 UDP，不可设置 `udp=true`。直接解析链接时，未提供的可选参数通常交由内核使用默认值，显式的 `false` 和 `0` 会保留。

<details>
<summary>查看 MASQUE 链接参数</summary>

| 参数 | 说明 |
| --- | --- |
| `private-key` / `public-key` | 必填，客户端 ECDSA 私钥与服务器公钥，使用实际配置中的 Base64 值。 |
| `ip` / `ipv6` | 本地隧道地址，支持地址或 CIDR，如 `172.16.0.2/32`、`fd00::2/128`。 |
| `network` | `quic`、`h2`、`h3-l4proxy`；输入 `h3` 会归一为 `quic`。 |
| `sni` / `uri` | 服务器 SNI / CONNECT URI。 |
| `mtu` / `udp` | MTU / UDP 开关；布尔值支持 `true/false`、`1/0`。 |
| `skip-cert-verify` / `handshake-timeout` | 跳过证书验证 / 握手超时秒数。 |
| `remote-dns-resolve` / `dns` | 远程 DNS 开关 / DNS 列表；多个地址用逗号分隔或重复填写 `dns=`。 |
| `congestion-controller` / `cwnd` / `bbr-profile` | QUIC 拥塞控制参数。 |
| `ip-stack.mode` / `ip-stack.congestion-controller` | 嵌套的 IP 协议栈设置。 |
| `dialer-proxy` | 中转节点名称。 |
| `ip-version` | `dual`、`ipv4`、`ipv6`、`ipv4-prefer`、`ipv6-prefer`。 |
| `interface-name` / `routing-mark` | 绑定网卡 / 路由标记。 |
| `tfo` / `mptcp` | TCP Fast Open / Multi Path TCP；适用性由传输方式决定。 |
| `name-cert-verify` | 保留内核同名字段；当前 Mihomo MASQUE 中不改变证书名称校验行为。 |
| `smux.enabled` / `smux.protocol` | 多路复用开关 / 协议：`smux`、`yamux`、`h2mux`。 |
| `smux.max-connections` / `smux.min-streams` / `smux.max-streams` | 多路复用连接数与流数量。 |
| `smux.statistic` / `smux.only-tcp` / `smux.padding` | 统计 / 仅 TCP / 填充开关。 |
| `smux.brutal-opts.enabled` / `smux.brutal-opts.up` / `smux.brutal-opts.down` | TCP Brutal 开关 / 上传与下载带宽。 |

嵌套字段用点号连接，例如 `smux.enabled=true`、`smux.brutal-opts.up=50`，输出时还原为多层 YAML。`smux` 需要服务端支持 sing-mux，参数组合与内核限制见 [Mihomo 通用字段](https://wiki.metacubex.one/config/proxies/)及 [MASQUE 文档](https://wiki.metacubex.one/config/proxies/masque/)。

</details>

## 规则与覆写

### INI 规则配置

通过管理页或 `SUBCONFIG` 指定 INI 配置，生成策略组、`rule-providers` 和分流规则。远程规则集和内联规则按 INI 原有顺序匹配，`FINAL` / `MATCH` 放在最后。未指定兜底规则时，优先使用配置中的漏网之鱼或节点选择组，否则使用第一个可用组。Clash 节点与策略组重名时，节点自动添加编号。

```ini
[custom]
ruleset=国内直连,https://example.com/rules/direct.list
ruleset=国内直连,[]GEOIP,CN
ruleset=节点选择,[]FINAL
```

上例需替换为可访问的规则地址。管理页内置常用预设，通常可先选择预设，再按需调整。

### YAML 覆写

通过管理页、`OVERRIDE` 或 `?override=` 提供 YAML 地址 / 文本，合并到生成的 Clash 配置中。设为 `none`、`off`、`false` 或保存空值可禁用覆写。

| 写法 | 合并效果 |
| --- | --- |
| 普通对象 | 递归合并子字段。 |
| 普通数组 | 替换原数组；`[]` 可清空数组。 |
| `+rules` | 将规则前置。 |
| `rules+` | 将规则追加到末尾，执行顺序仍受已有 `MATCH` 规则影响。 |
| 对象键 `key!` | 替换整个对象，而非递归合并。 |

```yaml
dns:
  enable: true
  nameserver:
    - https://dns.alidns.com/dns-query
  fallback: []
+rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
```

项目使用轻量 YAML 解析器处理常用配置结构。复杂 YAML 语法（如锚点、别名、多行块标量）不保证兼容，覆写后应使用客户端内核检查最终配置。

默认生成的 Mihomo 控制接口监听 `127.0.0.1:9090`。需要局域网管理时，在自己的覆写中显式配置 `external-controller` 和 `secret`；覆写也可改变其他基础配置。

### 下载方式与缓存

| 下载方式 | 客户端获取规则的行为 |
| --- | --- |
| `worker`（默认） | 支持的规则地址经本 Worker 的 `/{TOKEN}/rule` 中继；源站失败时尝试镜像，规则缓存 24 小时。 |
| `direct` | 客户端使用原始规则地址。 |
| 镜像前缀 | 为支持的 GitHub 规则地址添加指定镜像前缀，例如 `https://gh-proxy.com/`。 |

GitHub 规则可使用上述中继 / 镜像方式；`kelee.one` 等特定源会通过 Worker 携带所需 User-Agent 获取。Worker 读取远程 INI 与覆写时也会尝试候选来源，并使用 10 分钟内存缓存。上游可用性仍会影响更新结果；使用公共镜像时，该镜像会收到对应资源的请求。

## 节点扩展

### 链式中转

在节点列表中单独添加一行：

```text
dialer-proxy:// 节点A名称,节点B名称#生成的节点名称
```

例如 `dialer-proxy:// 节点A,节点B#A经B` 会复制 A 的配置，生成 `A经B`，由 B 中转、A 落地，原节点保留。名称按汇聚后的节点名称匹配。

省略 `#生成的节点名称` 时，使用 `A名称-B所在地区码`，如 `A名称-HK`；无法识别 B 的地区码时，需显式填写名称。无效引用、命名冲突等规则会被忽略。此指令仅作用于 Clash / Mihomo，字段语义见 [Mihomo dialer-proxy 文档](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/)。

### Cloudflare 优选 IP

在节点列表中添加 `cfip://` 指令，使用已有优选结果扩展 CDN 节点。该功能按给定地址生成节点，地址可用性由使用者确认。

```text
# 指定匹配条件，保留原节点
cfip:// sg.example.com => 104.16.0.1#线路1, 172.67.0.1:443#线路2

# 生成后替换原节点
cfip:// replace: sg.example.com => 104.16.0.1#优选

# 省略匹配条件，自动选择符合条件的 CDN 节点
cfip:// 104.16.0.1#线路1, 172.67.0.1#线路2
```

支持 IPv4、`[IPv6]:端口` 和域名，继承原节点的 SNI、WebSocket Host、ALPN 等连接参数；缺省的 SNI / Host 可从原服务器名补全。自动匹配适用于已开启 TLS 的 WS / gRPC / H2 CDN 节点，会跳过 Reality 等不适用的节点。扩展结果同时用于 Clash 与 Base64 输出。

## 配置来源与优先级

绑定 KV 后，节点、规则、下载方式和覆写保存在同一个 `settings.v1.json` 配置中，每次保存只写一次 KV。绑定后不再合并环境变量 `LINK`、`LINKSUB`。未绑定 KV 时，使用 `LINK` 并追加 `LINKSUB`；这两个变量中的多条来源使用**实际换行**分隔。

**从旧版升级**：新配置不存在时，仍读取 `LINK.txt`（或 `/LINK.txt`）、`CONFIG.txt`、`GHPROXY.txt`、`OVERRIDE.txt`。首次保存成功后以新配置为准，旧键保留但不再同步。直接维护旧键的脚本需要改用管理页保存接口或读写新配置；回滚旧版前请先备份最新配置。

| 配置 | 优先级，从高到低 |
| --- | --- |
| 节点来源 | KV `link`（允许空值）→ 内置来源；无 KV 时使用 `LINK` 或内置来源，并追加 `LINKSUB`。 |
| INI 规则 | `?config=` → KV `subConfig` → `SUBCONFIG` → 内置规则。 |
| 下载方式 | `?ghproxy=` → KV `ghProxy` → `GH_PROXY` / `GHPROXY` → `worker`。 |
| YAML 覆写 | `?override=` / `?ov=` → KV `override` → `OVERRIDE` → 内置覆写。已保存的空值可禁用。 |

当前内置来源：

| 用途 | 默认值 |
| --- | --- |
| 未配置的节点来源 | `https://cfxr.eu.org/getSub` |
| INI 规则配置 | [my.ini](https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/my.ini) |
| YAML 覆写 | [override.yaml](https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/override.yaml) |

这些远程资源由各自维护者更新。可在管理页替换为自己的来源，或将 `OVERRIDE` 设为 `none` 禁用默认覆写。

## 环境变量

`TOKEN` 用于管理员鉴权；其余变量按需设置。KV 是绑定项，名称为 `KV`。

| 变量 | 默认 / 示例 | 说明 |
| --- | --- | --- |
| `TOKEN` | 必填，随机长字符串 | 主订阅与管理页凭证；未配置时，管理员入口关闭。 |
| `GUESTTOKEN` / `GUEST` | 可选 | 访客订阅凭证，`GUESTTOKEN` 优先；未设置时从 `TOKEN` 派生，管理页提供对应链接。 |
| `LINK` | 多行节点 / 订阅地址 | 无 KV 时使用的主来源。 |
| `LINKSUB` | 多行远程订阅地址 | 无 KV 时追加到主来源。 |
| `SUBCONFIG` | 内置 `my.ini` | INI 规则 URL 或文本。 |
| `OVERRIDE` | 内置 `override.yaml` | YAML 覆写 URL 或文本；`none` 禁用。 |
| `GHPROXY` / `GH_PROXY` | `worker` | 规则下载方式：`worker`、`direct` 或镜像前缀；`GH_PROXY` 优先。 |
| `SUBNAME` | `CF-Workers-SUB` | 管理页名称与订阅文件名。 |
| `SUBUPTIME` | `6` | 通过响应头告知客户端的更新间隔，单位小时；实际更新由客户端执行。 |
| `SCV` | 默认关闭 | 设为字符串 `true` 时，为节点启用跳过证书验证。 |
| `TGTOKEN` / `TGID` | 默认关闭 | 同时提供机器人令牌与接收方 ID 后，发送编辑 / 订阅访问通知。 |
| `TG` | `0` | 设为 `1` 时额外通知异常访问，需要已配置 Telegram 参数。 |
| `URL302` | 可选 HTTP / HTTPS 地址 | 未授权访问时重定向到指定地址。 |
| `URL` | 可选 HTTP / HTTPS 地址 | 未设置 `URL302` 时，用于未授权访问的反向代理展示；两者均未设置时返回默认页面。 |

## 常见问题

**打开后显示默认 Nginx 页面，而不是管理页？**

核对 `TOKEN`、访问路径和部署环境。管理页需要名为 `KV` 的绑定、管理员凭证，以及不带查询参数的浏览器访问。未授权请求默认也可能返回 HTTP 200，应结合页面内容判断。

**已设置 `LINK`，为什么节点没有更新？**

绑定 KV 后，以管理页保存的节点列表为准；请在管理页修改。无 KV 时，检查环境变量是否使用实际换行，并确认部署已应用新值。

**MASQUE 导入成功，但客户端没有节点或无法连接？**

先确认已依次点击“填入节点列表”和“保存所有配置”，再更新 `?clash` 订阅。核对 Mihomo 内核是否支持 MASQUE，以及端点、密钥、隧道地址、SNI 和传输协议；`?b64` 会排除 MASQUE。

**规则、DNS 或 TUN 设置与预期不同？**

检查当前 INI、覆写和配置优先级。内置覆写也可能改变最终配置，可临时使用 `?clash&override=none` 比较结果。远程内容刚更新时可追加 `&flush=1` 请求刷新缓存。

**订阅更新慢，或者部分远程节点缺失？**

检查上游订阅、规则与覆写地址是否可访问。规则下载遇到 HTML 错误页或无法识别的内容时会尝试下一个候选来源。

远程订阅每次都重新拉取。遇到超时、服务错误或无法解析的内容时，当前 Worker 实例可回退到同一 URL 最近 30 分钟内的成功内容（最多 12 个来源，每份最多 262144 个字符）。实例重启或切换后不保证有缓存；401、403、404 等明确拒绝或删除的响应不会沿用旧数据。

响应头 `X-Subscription-Fallback: stale` 表示使用了旧数据，`partial` 表示仅返回可用来源。如果有来源失败且目标格式没有可用节点，返回 HTTP 503，请保留客户端原配置并稍后重试。管理页主动清空节点仍返回正常的空订阅。

## 开发与验证

核心实现在 [_worker.js](./_worker.js)，测试位于 [test](./test)。建议使用 Node.js 22 或更新版本，无需安装项目依赖：

```sh
node --check _worker.js
node --test
```

测试默认使用模拟上游，可离线运行。GitHub Actions 在推送和 PR 时执行语法检查与测试。要额外验证真实规则下载，在运行测试前设置环境变量 `SUB_LIVE_TESTS=1`，例如 PowerShell 中执行 `$env:SUB_LIVE_TESTS = '1'`。

## 许可证

[Apache License 2.0](./LICENSE)。
