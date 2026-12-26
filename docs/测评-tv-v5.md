# 测评 tv-v5（紧急修复 Cannot set address）

## 故障
tv-v4 电视实测连接失败「Cannot set address」，自动重连反复失败；tv-v3 能连。

## 根因（嫌疑高度指向，未真机复现确认）
tv-v4 把 tun-mtu 降到 1180。VpnService 适配器带 IPv6 地址（fd00::2/64）时
MTU 必须 >= IPv6 最小 MTU 1280，Builder.establish() 抛 Cannot set address。
tv-v3 的 1280 能连、tv-v4 唯一动到适配器参数的改动就是 MTU 1180
（keepalive/paths/FEC 都是核心侧参数，不碰适配器地址），与现象吻合。

## 修复
1. TV tun-mtu 改回 1280；其余 tv-v4 抗丢包参数保留（keepalive 3s、
   paths 3~4、FEC 强制开+min=2、看门狗提前自愈、IPv6 变化检测）。
2. 服务层防御：Builder.setMtu 时带 IPv6 地址自动 clamp 到 >=1280，
   旧持久化配置（1180）也不会再卡死。
3. 降级阶梯：连接失败逐级退参数重试（级1 mtu 回1280；级2 paths 回2、
   去 fec min/harq 回 tv-v3 组合），成功后更新持久化配置；
   诊断日志记录失败参数组合与降级过程。

## 自测
- ConfigFallback 单测 11 项全过（android/tests/ConfigFallbackTest.kt）。
- 构建成功，aapt2 核对包名 com.hass.yamabiko.tv / versionCode 5 /
  310.34-android-tv5；签名证书与 tv-v4 一致（同签名覆盖、配置保留）。
- 手机版共享代码同改（clamp+降级对手机版同样是防御），未重编手机版。

## 待真机验证
- 覆盖装 tv-v4 后直接连接 v6vps 是否成功（旧 1180 配置应被 clamp/降级救回）。
- 播 10 分钟看诊断日志重连次数（tv-v4 抗丢包参数是否有效仍待验）。
