# ⚙ 自建汇聚订阅 CF-Workers-SUB（原生内置转换引擎版）

![自建汇聚订阅 CF-Workers-SUB](./sub.png)

这是一个将多个节点和订阅合并为单一链接的工具。**内置原生轻量级转换引擎，完全无需依赖任何外部第三方后端转换服务（如 subconverter）**，毫秒级响应，彻底杜绝节点信息泄露与超时问题。

> [!TIP]
> **🚀 原生内置转换**：本版本直接在 Cloudflare Worker 本地完成所有节点解析、订阅聚合、规则分组与 Clash / Base64 配置生成，零外部网络中转，隐私安全 100% 保障，节点数量庞大时也能即刻响应！

---

## 🛠 功能特点

1. **原生 Clash (Mihomo) 配置生成：** 
   - 自动生成标准规范的 Clash / Mihomo YAML 配置文件。
   - 包含科学策略组：`节点选择`、`♻️ 自动选择`（url-test 延迟选优）、`🔯 故障转移`、`全球直连`、`全球拦截`、`🐟 漏网之鱼` 等。
   - 支持通过 `dialer-proxy:// 节点A名称,节点B名称#生成的节点名称` 生成链式中转节点；仅在 Clash / Mihomo 配置中生效，无效或循环规则会被忽略。
   - 支持通过 `cfip:// 匹配条件 => 优选IP1#别名1, 优选IP2#别名2` 为 CDN 节点扩展 Cloudflare 优选 IP（同时保留原 `sni`、`host` 与 `alpn`），**同时作用于 Clash 与 Base64 / Loon 订阅**。
   - 完整保留节点 `alpn`（如 `alpn=http%2F1.1`）、`fp`（`client-fingerprint`）与 `udp` 参数，支持 URI、Clash YAML（含多行与行内数组列表）及 Base64 双向往返。
   - **支持自定义规则配置文件 (SUBCONFIG)**：支持在后台管理页面自由选择预设或填写任何远程 `.ini` 规则集链接（如 `my.ini` 或 ACL4SSR 系列），自动生成对应的 `rule-providers` 与分流规则。
2. **原生 Base64 订阅生成：**
   - 将所有汇聚的自建节点和远程订阅解码后重新整合成纯净的 Base64 订阅链接，兼容 v2rayN、v2rayNG、Shadowrocket、NekoBox 等。
3. **服务端 Clash YAML 覆写引擎（基于 Clash Party 深度合并规范）：**
   - **一处配置，全端生效**：无需在每台手机、电脑客户端上手动配置覆写，直接在服务端生成订阅时完成深度合并！
   - 完全遵循 Clash Party 语义规范：支持 `+rules`（前置优先规则）、`rules+`（追加兜底规则）、`key!`（强制替换对象）、递归合并对象属性与清空数组（如 `fallback: []` 彻底防 DNS 泄露）。
   - 支持通过后台管理面板、KV (`OVERRIDE.txt`)、环境变量 (`OVERRIDE`) 或 URL 参数 (`?override=` / `?ov=`) 灵活配置与即时切换。
4. **真实节点参数保真（不预设多余默认值）：**
   - 严格根据节点链接填写的参数生成配置，不强制注入 `client-fingerprint`、`skip-cert-verify` 等默认字段，把控制权还给客户端自行处理默认策略。
   - 支持通过 `SCV` 环境变量控制证书验证全局策略。
5. **多格式与多协议深度支持：**
   - 协议支持：VLESS（含 Reality / XTLS / WS / gRPC）、VMess、Trojan、Shadowsocks (SS)、ShadowsocksR (SSR)、Hysteria 2 (Hy2)、TUIC，以及 MASQUE（支持通过本项目的链接格式汇聚并生成 Mihomo 配置）。
   - 订阅聚合：支持聚合明文节点、Base64 订阅，以及**直接从远程 Clash YAML 订阅中提取 proxies 节点**。
6. **便捷的 Web 可视化管理面板：**
   - 绑定 KV 并设置随机的 `TOKEN` 后，访问 `/{TOKEN}` 即可进入管理面板，在线编辑保存节点列表、SUBCONFIG 规则集、GHPROXY 镜像中继与 OVERRIDE 覆写配置，并自动生成快捷二维码。

---

## 📦 部署方法

### 方式一：Cloudflare Worker 快速部署（推荐）

1. 在 Cloudflare Worker 控制台中创建一个新的 Worker。
2. 将项目根目录下的 [_worker.js](file:///_worker.js) 内容完整复制并粘贴到 Worker 代码编辑器中保存并部署。
3. （可选）在 Worker 设置中绑定一个名为 `KV` 的 KV 命名空间，即可启用 Web 在线编辑后台。
4. 访问 `https://your-worker.workers.dev/auto` 即可开始使用！

### 方式二：Cloudflare Pages 部署

1. Fork 本项目到您的 GitHub 仓库。
2. 在 Cloudflare 控制台选择 Pages -> 连接到 Git，选择本项目进行部署。
3. 绑定自定义域并在环境变量或 KV 绑定设置即可。

---

## 📋 环境变量说明

| 变量名 | 示例 | 必填 | 备注 | 
|---|---|---|---|
| `TOKEN` | `请设置随机长令牌` | ✅ | 主订阅与后台管理访问凭证；请勿使用公开或容易猜到的值。未设置时，主订阅与管理入口会关闭。 |
| `GUEST` / `GUESTTOKEN` | `visitor123` | ❌ | 访客订阅凭证，只允许获取订阅，无法查看与编辑后台配置 | 
| `SUBCONFIG` | `https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/my.ini` | ❌ | Clash 规则集配置文件链接（也可直接在 Web 后台在线填写保存） |
| `OVERRIDE` | `https://raw.githubusercontent.com/xiaopowanyi/Base/refs/heads/main/override.yaml` | ❌ | Clash YAML 覆写文件链接或 YAML 文本（遵循 Clash Party 规范，也可在 Web 后台保存或设为 `none` 禁用） |
| `GHPROXY` | `worker` | ❌ | 规则集加速模式：`worker`（默认多源容灾）、`direct`（直连）、或镜像前缀 |
| `LINK` | `vless://... \n vmess://...` | ❌ | 节点链接与订阅链接列表（未绑定 KV 时使用环境变量作为数据源） |
| `LINKSUB` | `https://sub1.com \n https://sub2.com` | ❌ | 远程订阅链接列表 |
| `SUBNAME` | `CF-Workers-SUB` | ❌ | 导出的订阅与文件名称 |
| `SUBUPTIME` | `6` | ❌ | 客户端订阅自动更新时间间隔（小时） |
| `SCV` | `false` | ❌ | 是否跳过 TLS 证书验证（默认 `false` 保障安全；自签名证书可设为 `true`） |
| `TGTOKEN` | `6894123456:XXXXXX` | ❌ | Telegram 访问通知机器人 Token |
| `TGID` | `6946912345` | ❌ | 接收 TG 通知的账户或群组数字 ID |

---

## 🔗 客户端订阅方式

- **自适应订阅（推荐）**：`https://你的域名/auto`（自动根据客户端 UA 返回 Clash 配置或 Base64 订阅）
- **强制 Clash 订阅**：`https://你的域名/auto?clash`
- **强制 Base64 订阅**：`https://你的域名/auto?b64`
- **指定规则配置**：`https://你的域名/auto?clash&config=https://.../custom.ini`
- **指定/切换覆写配置**：`https://你的域名/auto?clash&override=https://.../override.yaml`（简写 `&ov=...`）
- **临时禁用覆写**：`https://你的域名/auto?clash&override=none`

### MASQUE 链接汇聚（Clash / Mihomo）

在后台节点列表或环境变量 `LINK` 中，每行填写一条 MASQUE 链接；Worker 会解析参数、加入自动汇聚与策略组，并通过 `?clash` 输出 Mihomo 的 `type: masque` 配置。远程明文、Base64 和 Clash YAML 订阅中的 MASQUE 节点也支持汇聚。

也可以点击后台节点列表右上方的 **“导入 MASQUE 文件”**，选择 usque 导出的 `.json` 或 Clash `.yaml` / `.yml` 文件（支持多选，单个文件最大 1 MiB）。后端解析完成后，会把生成的 `masque://` 链接追加到编辑框；检查后点击 **“保存所有配置”** 生效。导入会跳过重复链接，并显示各文件的解析错误。

- usque JSON：读取 `private_key`、`endpoint_pub_key`、`ipv4`、`ipv6`，自动清理公钥的 PEM 头尾和换行；按文件实际提供的 `endpoint_v4`、`endpoint_v6`、`endpoint_h2_v4`、`endpoint_h2_v6` 分别生成 QUIC / H2 节点。端口未提供时使用 443，启用 UDP；不会把设备 ID 等账号管理字段写入链接。
- Clash YAML：提取 `proxies` 中的 MASQUE 节点，保留专用参数、通用出站字段和嵌套配置。其他协议节点不会作为 MASQUE 导入。
- **MASQUE 只加入 Clash / Mihomo 订阅。** `?b64` / `?base64` 和自适应选择 Base64 时，都会排除 MASQUE，保留其他协议节点。

下面是本项目约定的输入格式，替换服务器、密钥和地址后即可使用：

```text
masque://masque.example.com:443?private-key=CLIENT_ECDSA_KEY&public-key=SERVER_ECDSA_KEY&ip=172.16.0.2%2F32&network=quic&udp=true#MASQUE
```

| 参数 | 说明 |
|---|---|
| `private-key` / `public-key` | 必填，Base64 编码的 ECDSA 客户端私钥 / 服务器公钥，使用实际 MASQUE 配置中的值 |
| `ip` / `ipv6` | 本地隧道地址，如 `172.16.0.2/32`、`fd00::2/128`；普通 QUIC / H2 模式至少填写一项 |
| `network` | 可选：`quic`（Mihomo 默认值）、`h2`、`h3-l4proxy`；后者不支持 UDP，应填写 `udp=false` |
| `sni` / `uri` | 可选，服务器 SNI / CONNECT URI |
| `mtu` / `udp` | 可选，MTU / 是否启用 UDP；布尔值支持 `true/false` 和 `1/0` |
| `skip-cert-verify` / `handshake-timeout` | 可选，跳过证书验证 / 握手超时秒数，保留显式的 `false` 和 `0` |
| `remote-dns-resolve` / `dns` | 可选，远程 DNS 开关 / DNS 地址列表；多个 DNS 用逗号分隔或重复填写 `dns=` |
| `congestion-controller` / `cwnd` / `bbr-profile` | 可选，QUIC 拥塞控制参数 |
| `ip-stack.mode` / `ip-stack.congestion-controller` | 可选，对应 Mihomo 中嵌套的 `ip-stack` 配置 |
| `dialer-proxy` | 可选，指定中转节点名称 |
| `ip-version` | 可选，出站 IP 策略：`dual`、`ipv4`、`ipv6`、`ipv4-prefer`、`ipv6-prefer` |
| `interface-name` / `routing-mark` | 可选，绑定的网卡名称 / 路由标记整数 |
| `tfo` / `mptcp` | 可选，TCP Fast Open / Multi Path TCP；仅对 TCP 传输生效 |
| `name-cert-verify` | 可选，保留内核同名字段；当前 Mihomo MASQUE 中是占位参数，不改变证书名称校验行为 |
| `smux.enabled` / `smux.protocol` | 可选，多路复用开关 / 协议（`smux`、`yamux`、`h2mux`） |
| `smux.max-connections` / `smux.min-streams` / `smux.max-streams` | 可选，多路复用连接数及流数量参数 |
| `smux.statistic` / `smux.only-tcp` / `smux.padding` | 可选，连接统计 / 仅 TCP / 填充开关 |
| `smux.brutal-opts.enabled` / `smux.brutal-opts.up` / `smux.brutal-opts.down` | 可选，TCP Brutal 开关 / 上传 / 下载带宽，支持内核接受的带宽值与单位 |

嵌套字段在链接中用点号表示，如 `&smux.enabled=true&smux.brutal-opts.up=50`，后端会还原为多层 YAML。`smux` 需要服务端支持 sing-mux；连接数和流数量的组合限制请遵循 [Mihomo 通用字段文档](https://wiki.metacubex.one/config/proxies/)。

所有参数值使用 URL 编码，尤其密钥中的 `+`、`/`、`=` 应编码为 `%2B`、`%2F`、`%3D`。可以用 JavaScript 自动生成链接，避免手动编码：

```javascript
const params = new URLSearchParams({
  'private-key': '实际的Base64客户端ECDSA私钥',
  'public-key': '实际的Base64服务器ECDSA公钥',
  ip: '172.16.0.2/32',
  network: 'quic',
  udp: 'true'
});
const link = 'masque://masque.example.com:443?' + params.toString() + '#' + encodeURIComponent('香港 MASQUE');
console.log(link);
```

服务器和端口必须显式填写，IPv6 服务器使用 `[IPv6]:端口` 格式。未填写的可选参数不注入默认值；缺失必要字段或参数类型不合法的节点会被忽略。去重时会区分密钥、隧道地址和其他 MASQUE 参数，保留同一服务器的不同配置。

上述 `masque://` 是本项目的汇聚输入格式。客户端使用 `?clash` 订阅获取生成的 YAML，并使用支持 MASQUE 的 Mihomo 内核；Base64 订阅不输出这些链接。字段含义见 [Mihomo MASQUE 官方文档](https://wiki.metacubex.one/config/proxies/masque/)。

### 节点链式中转（仅 Clash / Mihomo）

在节点与机场订阅列表中，节点链接或订阅链接之外单独增加一行：

```text
dialer-proxy:// 节点A名称,节点B名称#生成的节点名称
```

例如 `dialer-proxy:// 节点A,节点B#A经B` 会保留节点 A，并额外生成名为 `A经B` 的节点。该节点复制 A 的参数，通过 B 节点中转，最终仍由 A 落地。A、B 名称按聚合后输出的节点名称匹配。省略 `#生成的节点名称` 时仍会生成新节点，名称默认为 `A名称-B所在地区码`，例如 `A名称-HK`；A 不会被修改。无法识别地区码、节点不存在、格式错误、生成名称冲突或规则形成循环时，对应规则会被忽略，不影响其他有效规则和订阅生成。Base64 订阅会忽略此指令并保持原有输出。Mihomo 的 `dialer-proxy` 字段语义见[官方文档](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/)。

### Cloudflare 优选 IP 扩展（Clash 与 Base64 / Loon 通用）

在节点列表中单独增加一行：

```text
cfip:// 节点或域名匹配 => 优选IP1#别名1, 优选IP2:端口#别名2
```

- 默认保留原节点，并为每个匹配到的节点按指定优选 IP（支持 IPv4、带括号 `[IPv6]:端口` 及优选域名）生成克隆节点，自动继承原 `sni`、WebSocket `Host` 请求头、`alpn` 与 `fp`（若原节点省略了 `sni` / `host`，会自动从原 `server` 补全）。
- 在指令前加上 `replace:`（例如 `cfip:// replace: sg.example.com => 104.16.0.1#移动, 172.67.0.1#电信`）可在生成优选节点后移除原节点。
- 省略 `匹配条件 =>`（如 `cfip:// 104.16.0.1#CF1, 104.16.0.2#CF2`）时，自动匹配所有开启 TLS 的 WS/gRPC/H2 CDN 节点（跳过 Reality/SS/SSR/直连节点）。
- 与 `dialer-proxy://` 不同，`cfip://` 对 `?clash` 和 `?b64` 订阅**同时生效**，便于 iPhone Loon 等通过 Base64 订阅同步获取优选节点。
