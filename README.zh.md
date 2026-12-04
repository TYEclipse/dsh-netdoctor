# dsh-netdoctor 🩺 网络诊断工具箱

DeepSeek Harness (dsh) 插件：11 个只读网络探针，**零运行时依赖**（仅 Node.js 内置模块）。

让 Agent 直接排查常见网络问题——"服务器连不上？端口通不通？证书何时过期？公共 DNS 返回了什么？域名是谁注册的、何时到期？"——而不必猜测或绕道 shell 命令。

## 工具一览

| 工具 | 用途 | 实现 |
|------|------|------|
| `dns_lookup` | 查询 A / AAAA / CNAME / MX / TXT / NS / SOA / SRV / PTR / CAA 记录，可指定自定义 DNS 服务器（验证解析生效情况） | `node:dns` |
| `dns_propagation` | 用多个公共解析器并行查询同一条记录，报告哪些解析器一致、哪些不同——按记录内容分组，「6 个里 4 个一致」由数据实算；失败或超时的解析器如实报失败，不并进多数票 | `node:dns` |
| `email_dns` | 只用 DNS 判断邮件是否可用：MX 记录（含 null MX「0 .」信号与 RFC 5321 的 A/AAAA 兜底）、SPF 记录拆成逐条机制并给出 DNS 查询数（RFC 7208 每次评估上限 10）与结尾 `all` 限定符、`_dmarc.<域名>` 的 DMARC 标签（`p` / `sp` / `pct` / `rua` / `ruf`），以及你指定的 DKIM 选择器。问题按严重度分级返回：查不到记录就说查不到，查询失败就说查询失败 | `node:dns` |
| `ping_host` | ICMP ping，报告丢包率与 min/avg/max 往返时延 | 系统 `ping` |
| `check_port` | TCP 连接探测：**开放 / 关闭 / 被过滤 / 不可达**，含连接耗时 | `node:net` |
| `check_tls` | 真实 TLS 握手；报告协议、加密套件、证书主体/签发者、有效期、**剩余天数**、SAN、SHA-256 指纹（只检查不信任，可诊断自签名/过期证书） | `node:tls` |
| `tls_chain` | 逐层核验服务端**实际发送**的证书链：每张证书的主体/签发者、有效期、剩余天数、CA 标记、签名算法、指纹；**每一层是否由下一张签发并验签通过**；链是否走到自签根、该根是否在 Node 内置根库、叶子证书是否覆盖所请求主机名。问题按严重度分级返回稳定 code（`incomplete-chain`、`issuer-mismatch`、`signature-invalid`、`leaf-expired`、`expiring-soon`、`root-not-trusted`、`hostname-mismatch`），把「浏览器说证书无效」翻译成「缺中间证书」还是「根不受信」——这两种修法完全不同 | `node:tls` |
| `check_http` | 抓取一个 HTTP(S) URL 并自动跟随跳转：状态行、**跳转链**（相对 `Location` 按 RFC 3986 解析）、**分阶段耗时**（DNS / TCP 连接 / TLS 握手 / 首字节 / 总耗时，同一时钟的累计刻度）、值得审计的响应头（content-type、cache-control、HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、CORS）以及读到多少正文。Cookie 只计数、不回显取值 | `node:http` / `node:https` |
| `trace_route` | 逐跳路由追踪，含每跳时延 | 系统 `traceroute` / `tracert` |
| `my_ip` | 本机公网 IP，可选归属地信息（国家/地区/城市/运营商/AS/时区/坐标，ip-api.com 免费免密钥），失败自动降级为纯 IP | HTTP(S) GET |
| `whois` | WHOIS 注册信息查询（经典 TCP 43 协议）：经 whois.iana.org 引用链自动发现注册局服务器（附常见 TLD→注册局兜底表，IP 字面量走 ARIN），返回原始 WHOIS 文本 + 结构化摘要（注册商/状态/创建·更新·到期日期/NS 服务器） | `node:net` 裸 socket |

## 安全模型

- 全部工具**只读**：不写文件、不改配置、无副作用。
- 外部命令（`ping`/`traceroute`/`tracert`）以**固定参数数组**调用、**绝不经过 shell**；目标地址先经严格校验。
- 每个探针都有**硬超时**，绝不拖死会话。
- `whois` 仅向注册局服务器发起 TCP 43 出站连接并发送单行查询——无凭据、无第三方 API 密钥。
- `my_ip` 的归属地查询可逐次关闭（`includeGeo: false`）或配置全局关闭，隐私可控。
- `check_http` 从不做认证：URL 里带账号密码会直接被拒，Cookie 只计数不回显，跳转只跟随到 `http`/`https` 目标。

## 安装

```yaml
plugins:
  dsh-netdoctor:
    github: TYEclipse/dsh-netdoctor
```

或在 DSH Web GUI 插件市场 / 任意 dsh 插件目录中搜索 `dsh-netdoctor`（topic `dsh-plugin`）。

## 用法

直接提问即可，工具自动可用：

- "检查 db.internal.example.com 的 5432 端口是否开放"
- "example.com 的 TLS 证书什么时候过期？"
- "https://example.com/login 跳转太多，看看跳转链和慢在哪一层"
- "追踪到 1.1.1.1 的路由，找出丢包的位置"
- "用 8.8.8.8 查询 example.com 的 A 记录"
- "example.com 新加的 A 记录生效了吗？在几个公共解析器上对比一下"
- "我们的公网 IP 是多少？在哪个城市？"
- "example.com 是谁注册的？域名注册什么时候到期？"
- "浏览器说证书无效，帮我逐层看链断在哪里——是缺中间证书还是根不受信？"

每个工具返回结构化结果 + 会话内的紧凑文本摘要。

`tls_chain` 对典型的「发了中间证书但没发根」的服务端，文本摘要结尾是这样的：

```
example.com:443 — TLS TLSv1.3 / TLS_AES_256_GCM_SHA384 — not trusted ❌
  chain: 2 certificate(s), does not reach a root
  [0] CN=example.com
      issuer: CN=Example Intermediate CA
      valid: 2026-01-01T00:00:00.000Z → 2027-01-01T00:00:00.000Z  (365 days remaining)
      issued by next: yes, signature valid · sig sha256WithRSAEncryption
  [1] CN=Example Intermediate CA (CA:TRUE)
      issuer: CN=Example Root CA
      valid: … (3650 days remaining)
      root of the presented chain · sig sha256WithRSAEncryption
  ❌ incomplete-chain: chain stops at depth 1 (CN=Example Intermediate CA), which is not self-issued
  note: trust is evaluated here, not by the handshake …
```

最后两行的意义：只报「无效」的校验器要人再猜；`incomplete-chain` 加断点主体直接说明**缺的是哪一层**。

## 配置

全部可选，默认值如下：

```yaml
plugins:
  dsh-netdoctor:
    timeoutMs: 3000        # TCP/TLS 探测默认超时（100–60000 毫秒）
    pingCount: 4           # 默认 ping 次数（1–20）
    pingTimeoutSec: 2      # ping 每包等待秒数（1–60）
    maxHops: 20            # traceroute 最大跳数（1–64）
    traceTimeoutSec: 2     # traceroute 每跳等待秒数（1–30）
    includeGeo: true       # my_ip 是否附带归属地信息
    httpTimeoutMs: 5000    # my_ip HTTP 请求超时（1000–60000 毫秒）
    whoisTimeoutMs: 5000   # WHOIS 查询超时（TCP 43，1000–60000 毫秒）
    propagationTimeoutMs: 5000  # dns_propagation 每个解析器的应答期限（100–60000 毫秒）
```

## 平台说明

- **Windows**：系统自带 `ping` 与 `tracert`，开箱即用。
- **macOS**：`ping` 开箱即用；`traceroute` 默认未安装，缺失时工具会给出 `brew install traceroute` 的明确提示。
- **Linux**：两者均为标准工具（`iputils` / `traceroute`）；极简容器可能需要 `iputils-ping` 与 `traceroute` 包。
- 少数环境（如受限 ICMP 策略）下 ping/traceroute 可能需要提权；失败会显式报告而非静默吞掉。

## 开发

```bash
pnpm install
pnpm build      # tsc → dist/
pnpm test       # vitest — 67 个用例，全程离线（mock DNS、本地 TCP/TLS 服务器、解析器夹具）
pnpm lint       # oxlint src test
```

## License

MIT © TYEclipse
