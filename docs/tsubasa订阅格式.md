# tsubasa:// 订阅格式

与上游 yamabiko 的分享链接格式一致（上游实现：`internal/subscribe` 的 `ParseURI` / `Node.URI` / `ParseSubscription`），安卓端与桌面端互通。

## 单条链接

```
tsubasa://PASSWORD@host:port?look=quic&sni=www.fastly.com#节点名
```

示例（占位符）：

```
tsubasa://example-password@203.0.113.1:15300?look=quic&sni=www.fastly.com&hello=browser&paths=4&fec=1&chinaDirect=1&streams=1&tun=10.9.0.2%2F24#示例节点
tsubasa://example-password@[2001:db8::1]:15300?look=quic&sni=www.fastly.com#IPv6节点
```

- `PASSWORD`：节点密码，百分号编码（`@ : / # ? & = + 空格` 等特殊字符必须编码；中文按 UTF-8 编码）。无密码可省略 `PASSWORD@`。上游语义：`user:pass@` 形式整体拼回为密码 `user:pass`。
- `host:port`：服务器地址与端口，端口必填（1–65535）；IPv6 主机用方括号。
- `#节点名`：显示名，百分号编码；省略时用 `host:port` 作名。

## 上游参数（query）

| 参数 | 取值 | 缺省 | 说明 |
|---|---|---|---|
| `transport` | `udp` / `tcp` / `faketcp` / `faketcp-auto` | `udp` | 传输方式 |
| `obfs` | `tls` / `none` | 关 | 外层混淆；`obfs=tls` 为开，缺省或 `none` 为关 |
| `sni` | 域名 | 空 | look 的服务器名（安卓端 look=quic 时必填，默认 `www.fastly.com`）；sni 单独出现无 look 时安卓端判失败 |
| `look` | `quic` / `tls` | 空 | 伪装浏览器握手，须配 `sni`，与 obfs 互斥；安卓端只认 `quic`（`tls`/未知值判失败），无 look 的旧链接默认 plain（look 关，v25 起），obfs 按写明的值保留；只有明确写 `look=quic`+`sni` 才开 look |
| `hello` | `browser` | 空 | 313 上游参数：服务端是新版（312.25 之后），look 握手直接用浏览器式 hello；安卓端 look=quic 导出恒带 `hello=browser`，解析保存往返，plain 不带 |
| `via` | 中继链密码 | 空 | 经 tsubasa-middle 中继链连接，不可与 `transport=tcp` 同用 |

安卓端目前只支持 UDP + look=quic：带 `transport=tcp/faketcp/faketcp-auto`、`look=tls`/未知 look、look 缺 sni、sni 单独出现、look 与 `obfs=tls` 同现、`via` 的链接导入时判失败跳过并报数，不静默降级。quic 导出不带 `obfs=tls`（互斥）；plain+obfs 导出带 `obfs=tls`+`nolook=1`。JSON 导入同口径：无 `look` 字段默认 plain，明确 `"look":"quic"` 才开。

## 安卓端扩展参数

安卓节点特有字段用扩展参数携带，上游桌面端解析时忽略未知参数，链接仍可导入桌面端：

| 参数 | 取值 | 缺省 | 说明 |
|---|---|---|---|
| `paths` | 整数 | `4` | 多路径数 |
| `fec` | `1` / `0` | `1` | FEC 前向纠错开关 |
| `streams` | `1` / `0` | `1` | streams（TCP 走流）开关，v21 起可关；连接配置 `[streams] tcp=true/false` |
| `chinaDirect` | `1` / `0` | `1` | 国内直连分流（关=全局）；导入也认 `china-direct`、`domestic` |
| `tun` | CIDR | `10.9.0.2/24` | 隧道地址 tun-addr（`/` 须编码为 `%2F`） |
| `nolook` | `1` | 无 | look 关的显式标记（v22 起）；上游链接 look 只认 quic/tls，写 `look=none` 会被桌面端判坏链接，故关 look 用此扩展参数，桌面端忽略后按无 look 导入 |
| `lookName` | 域名 | `www.fastly.com` | look 关时保留的域名（与 `nolook=1` 同用） |

安卓端导出时总是写全扩展参数，导出再导入字段无损。

## 订阅文本

一行一条链接，空行忽略；也接受整体 base64 包裹（标准/URL-safe、有无填充均可，与上游一致）。安卓端导入自动识别 JSON、单条/多行订阅、base64 订阅，追加导入、同名自动改名，失败行跳过并报成功/失败数。

```
tsubasa://example-password@203.0.113.1:15300?look=quic&sni=www.fastly.com#节点一
tsubasa://example-password@[2001:db8::1]:15300?look=quic&sni=www.fastly.com#节点二
```

桌面端 yamabiko 配置里也可直接写 `nodes = ["tsubasa://…", …]`，或用订阅 URL 拉取（见上游 `yamabiko.example.toml`）。

**注意：链接与订阅文本都含明文密码（仅编码、非加密），请勿外泄。**
