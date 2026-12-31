# tsubasa + yamabiko 资料与安卓版

[tsubasa](https://github.com/AFK-in-RL/tsubasa) 是为烂线路而生的 UDP 隧道（FEC 前向纠错重建丢包、多路径选优、避开被中间设备丢弃的包长区间），[yamabiko](https://github.com/AFK-in-RL/yamabiko) 是它在 Windows/Linux 上的桌面 VPN 客户端。本仓库整理两者的详细资料、服务端部署方法，并开发官方暂缺的安卓客户端。

## 内容

- [docs/详细整理.md](docs/详细整理.md)：机制、作者实测数据、客户端功能、手机端现状、风险与限制（基于 v1.0.0-rc.3 整理，客户端/服务端已更新上游 v310.34（2026-12-23，协议 v2 与 300 世代不互通须同升））
- [docs/服务端部署.md](docs/服务端部署.md)：Linux VPS 上部署 tsubasa-tun 服务端（systemd）的完整步骤
- [docs/tsubasa订阅格式.md](docs/tsubasa订阅格式.md)：tsubasa:// 分享链接与订阅文本格式（与上游桌面端互通）
- `android/`：yamabiko 安卓版源码（gomobile 核心 + Kotlin VpnService）

## 安卓版

- v1（1.0.0-rc.3-android1）：配置、启停、日志，国内直连/全局分流，真机 IPv4 实测连通
- v2（1.0.0-rc.3-android2）：状态栏图标与前台通知（显示服务器/时长/累计流量，带停止/重启按钮）、主界面启动/停止/重启服务、出口 IP 与直通 IP 显示、隧道实时速率、代理测速（经隧道下载）与直通测速（绑底层网络绕过 VPN）对比
- v3（1.0.0-rc.3-android3）：多节点管理（新增/编辑/删除/点选切换，连接中切换自动重启服务；从 v2 单节点配置自动迁移，预置 IPv4 与 IPv6 两个节点）、界面与通知显示软件版本号
- v4（1.0.0-rc.3-android4）：节点延迟测试（一键测全部节点，ICMP ping 3 次平均、ping 不通回退绑底层网络的 TCP 连接计时并标注，IPv6 节点用 ping6；结果持久化显示，绿 <100ms / 黄 100–250ms / 红 >250ms 或超时；VPN 连接中提示 ping 可能走隧道）
- v5（1.0.0-rc.3-android5）：通知与界面网速分两行显示（展开通知上行一行、下行一行，各带实时速率与累计流量，BigTextStyle；界面实时速率同样两行），通知标题显示节点名

- v6（1.0.0-rc.3-android6）：节点导入导出（全部节点导出 JSON 可复制/分享、粘贴 JSON 导入追加同名自动改名，格式带 app/version 字段，兼容节点数组；导出含密码勿外泄）；修复第一次点测试延迟界面消失（延迟测试后台线程全程异常保护、测试中禁用按钮、ping 输出改线程安全缓冲、保存用快照防并发）；节点编辑「保存节点」按钮（未保存切换自动保存）；界面与通知两行网速区分代理/直连流量（直连为 TrafficStats 总量减 2×隧道量的估算）

- v7（1.0.0-rc.3-android7）：局域网直连开关（默认开，持久化，连接中切换自动重启服务生效）——私有网段 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、链路本地 169.254.0.0/16、组播 224.0.0.0/4 及 IPv6 本地链路 fe80::/10、ULA fc00::/7 不进隧道，连着 VPN 也能访问路由器（192.168.x.x）与局域网设备；实现为把局域网网段并入核心 outside 排除表算补集 addRoute（兼容 minSdk 26），隧道自身网段（10.9.0.0/24、fd00::/64）单独保留进隧道；通知展开显示局域网直连开/关

- v8（1.0.0-rc.3-android8）：修「锁屏后状态栏图标消失」——通知渠道换新 ID（`vpn_status_v8`）升为 IMPORTANCE_DEFAULT（无声无震，旧 LOW 静默渠道删除，已建渠道 importance 改不了故换 ID），通知与渠道锁屏可见性设为 VISIBILITY_PUBLIC、类别 CATEGORY_SERVICE、Android 12+ 前台服务通知立即显示（FOREGROUND_SERVICE_IMMEDIATE），渠道只建一次、每 2 秒同 ID 更新；状态栏小图标改单色白色剪影+透明镂空（旧图标黑色填充在状态栏只认 alpha 会压成实心块），桌面图标拆为独立资源；前台服务补 Android 14 specialUse 权限与子类型声明，startForeground 带类型参数；服务被杀后 START_STICKY 空 intent 自恢复（上次会话持久化，VPN 授权被撤销或用户主动停止时不恢复、不死循环）；界面新增「后台保活设置」入口与状态行（请求忽略电池优化、应用详情耗电管理、OPPO/ColorOS 自启动管理尽力直达，并附文字路径引导）
- v10（300.05-android10）：核心升上游 v300.05（FEC 性能优化，AVX-512+GFNI；协议兼容 rc.3 服务端），功能同 v9
- v11（300.07-android11）：核心升上游 v300.07（streams 关闭泄漏修复、FEC 纠错更省；协议未变，与 300.05/300.04/rc.3 服务端互通），功能同 v10；pacing（cc）实验功能仍有 bug，保持关闭
- v12（300.07-android12）：断流看门狗——断流时上下行仍有少量流量（吞吐塌陷而非全死），故每 45 秒经隧道做真实往返探测（TCP 连接+HTTP 小数据，8 秒超时），连续 2 次不通自动重连（退避 2/5/10/20/30 秒，10 分钟最多 5 次，超限停止并说明）；底层网络消失（WiFi↔移动切换）防抖 4 秒主动重启隧道；keepalive 由默认 15s 缩到 10s 防 NAT 映射过期。核心仍 v300.07，功能同 v11
- v13（300.07-android13）：tsubasa:// 订阅导入导出——全部节点导出为订阅文本（一行一条）、当前节点导出单条链接，格式与上游 yamabiko 分享链接一致（`tsubasa://密码@host:port?obfs=tls#节点名`），安卓特有字段（paths/fec/国内直连/tun-addr）用扩展参数携带、桌面端可直接导入；导入自动识别 JSON、tsubasa:// 单条/多行订阅、base64 包裹订阅，追加同名改名、失败行跳过报数。核心仍 v300.07，含 v12 看门狗
- v14（300.07-android14）：界面重做为四标签（仪表盘/流量/代理/设置）悬浮底栏+卡片化布局——仪表盘状态卡（状态胶囊/当前节点/运行时长/圆形启停按钮）与网络速度双格卡、流量页累计与测速、代理页节点卡片列表（搜索/点选切换/延迟胶囊）与导入导出、设置页局域网直连/后台保活/日志/关于；界面设计参考 [jidori0527/yamabiko-android](https://github.com/jidori0527/yamabiko-android)（PolyForm Noncommercial 1.0.0），仅借鉴 UI 组织、原生 Kotlin 自行实现，未使用其代码。功能与 v13 一致：状态栏通知（渠道/锁屏可见/停止重启/两行网速）、看门狗自动重连、局域网直连、订阅导入导出全部保留；同签名覆盖安装，旧节点与配置不丢。核心仍 v300.07
- v15（300.07-android15）：新图标（青绿渐变+白色双峰+回声弧+隧道拱门，自适应图标与各密度，状态栏小图标同步单色剪影）；新版本升级（设置页检查更新+启动自动检查每天最多一次，查 GitHub Releases 的 android-vN，有新版提示并在用户确认后 App 内下载调起安装器，不静默安装）；仪表盘点节点弹出节点选择（延迟胶囊/测延迟/去代理页）；修流量页刷新 IP 不显示（v14 重构漏回填）；暗色主题（浅色/深色/跟随系统，持久化）；代理页节点左滑删除（确认弹窗，连接中节点阻止删除）、双击节点编辑（改连接参数自动重连）。核心仍 v300.07，同签名覆盖安装
- v9（1.0.0-rc.3-android9）：所有说明默认折叠（后台保活说明、局域网直连说明、使用说明含测延迟/导入导出、日志、核心与许可证说明），点标题展开/收起；节点配置参数编辑区同样默认折叠，标题显示当前节点名+地址摘要，点开编辑，保存按钮在展开区内；后台保活说明增加小米 MIUI 路径（省电策略无限制、自启动、多任务下拉锁定、应用智能省电），自启动入口尽力直达 MIUI 自启动管理

- v20（310.34-android20）：核心升上游 v310.34（wire protocol 2，与 300 世代不互通，服务端须同升 310；streams 性能大改、服务端须开 -streams，客户端恒开并在订阅/JSON 标注 streams；pacing/cc 保持关闭）；修 Manifest 版本号漏同步（20/310.34-android20）。同签名覆盖安装，旧节点与配置不丢。测评见 docs/测评-v20.md

- v21（310.34-android21）：节点增加 streams 选择项（节点配置区+编辑弹窗开关，默认开、按节点保存，旧配置迁移默认开）；连接按开关生成 `[streams] tcp=true/false`，订阅 streams=1/0、JSON streams:true/false 同步导入导出；仪表盘显示 streams 标签。核心仍 v310.34，服务端不变。同签名覆盖安装。测评见 docs/测评-v21.md

- v22（310.34-android22）：节点增加 look 选项（节点配置区+编辑弹窗「look quic 伪装」开关与 look 域名输入，默认 quic / www.intel.com、按节点保存，旧配置迁移默认 quic 且 obfs 置关、节点密码不丢）；look 与 obfs 互斥，开 look 自动关并禁用 obfs，连接配置顶层写 `look="quic"`/`look-name` 且 `[obfs] enabled=false`，关 look 不写 look、保留 look-name、obfs 按开关；订阅导出 look=quic&sni=<域名> 不带 obfs=tls（关 look 用扩展参数 nolook/lookName，桌面端忽略后按无 look 导入），JSON look/lookName 同步；仪表盘显示 look quic 标签，改当前连接节点 look/域名自动重连。streams 保持默认开。核心仍 v310.34；服务端须改 `-look quic -look-site www.intel.com:443` 并去掉 `-obfs`。同签名覆盖安装。测评见 docs/测评-v22.md
- v29（313.43-android29）/ tv-v14（313.43-android-tv14）：核心升上游 v313.43（与 310/312/313 互通；streams 首次访问少一往返需两端同版，look 被掐 SNI 自动换端口/换名，多项安全修复）；适配 mobile TunnelControl 新返回类型 Answer{status,body}；默认 plain、look 域名 www.fastly.com、hello=browser、首次安装空列表不预置；同签名覆盖安装，旧节点与配置不丢。测评见 docs/测评-v29.md，真机项待实测。
- v32（314.03-android32）/ tv-v17（314.03-android-tv17）：核心升上游 v314.03（与 310/312/313 互通；服务端+客户端安全修复：持密码者特殊 stream 包卡死/结束服务端、session 无限占内存、云元数据地址封堵、桌面面板密码泄漏、出口包结束客户端；上游官方 Android 预览只作参考、不替代本客户端）；配置键无删除/改名，默认 plain、server-ports 未启用、look 域名 www.fastly.com、hello=browser、首次安装空列表不预置；同签名覆盖安装，旧节点与配置不丢。测评见 docs/测评-v32.md，真机项待实测。
- v31（313.91-android31）/ tv-v16（313.91-android-tv16）：核心升上游 v313.91（与 310/312/313 互通；look 场景改进：能通的域名在 UDP 443/8443 才通、新增 server-ports 只走指定端口、后填域名立即试、被墙环境起步更快、长距离多路径更稳；只升客户端即可、服务端 313.90 效果一样，本版服务端同步升 313.91）；server-ports 默认空=不限、未启用，默认 plain、look 域名 www.fastly.com、hello=browser、首次安装空列表不预置；同签名覆盖安装，旧节点与配置不丢。测评见 docs/测评-v31.md，真机项待实测。
- v30（313.90-android30）/ tv-v15（313.90-android-tv15）：核心升上游 v313.90（与 310/312/313 互通；修 313.43 及以前知密码者可一包停服务端、无密码占内存/洪泛挡新客户端；look 被掐同会话换 flow 继续，局域网域名隧道内可解析，纯 IPv6 网络可启动）；适配 mobile 新接口 PacketFlow.MemoryLeft（SetMemoryLimit 已删，沿用 256MB 进程总预算）；默认 plain、look 域名 www.fastly.com、hello=browser、首次安装空列表不预置；同签名覆盖安装，旧节点与配置不丢。测评见 docs/测评-v30.md，真机项待实测。


## 桌面客户端（Windows/macOS/Linux）

Release `desktop-314.03`：Windows amd64 为上游官方包（含 Flutter GUI 面板 yamabiko_gui.exe 与 wintun.dll，解压即用；未在 Windows 真机实测）；其余 darwin/arm64、darwin/amd64、linux/amd64、linux/arm64 为命令行客户端（无面板，交叉编译未实测，Linux amd64 已实测连通各服务端并确认 streams）。协议 v2，与 310/312/313 服务端互通；look 被掐换 flow 需服务端同为 313.90 或更新。GUI「订阅」对话框只接受订阅 URL；多行 tsubasa:// 在设置页节点列表粘贴（每行一条），或把 yamabiko.toml 放 exe 同目录。TUN 模式需管理员/root，SOCKS 模式免管理员。

## 快速开始

服务端（Linux root）：

```sh
TSUBASA_PASSWORD=<你的密码> tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -obfs -streams -multi
```

客户端配置要点：服务器地址、密码、`tun-addr = 10.9.0.2/24`、fec/obfs/streams 开。详见部署文档。

## 服务端

Release `server-314.03` 提供 tsubasa-tun 服务端（linux/amd64、linux/arm64、windows/amd64、darwin/arm64 为上游官方包，darwin/amd64 为源码交叉编译未实测），与客户端同版 314.03、协议 v2（与 310/312/313 互通），部署时加 -streams。Linux amd64 已逐台实测部署与出口，其余平台未真机实测。

## 许可证

tsubasa / yamabiko 上游为 PolyForm Noncommercial 1.0.0（源码可见、非商用免费，商用需向原作者单独授权）。本仓库的整理文档与安卓版代码仅供个人学习与自用，转发请保留上游许可证与 NOTICE。

## 上游源码（upstream/）

`upstream/tsubasa/` 与 `upstream/yamabiko/` 为上游 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) 与 [AFK-in-RL/yamabiko](https://github.com/AFK-in-RL/yamabiko) 的 v314.03 源码，用 git subtree --squash 并入，保留上游 LICENSE（PolyForm Noncommercial 1.0.0）与 NOTICE。非商业使用免费，商用需向上游作者单独授权。

以后同步上游新版：

```sh
git subtree pull --prefix=upstream/tsubasa https://github.com/AFK-in-RL/tsubasa.git v<新版本> --squash
git subtree pull --prefix=upstream/yamabiko https://github.com/AFK-in-RL/yamabiko.git v<新版本> --squash
```
