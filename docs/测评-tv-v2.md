# yamabiko Android TV tv-v2 测评

日期：2026-12-26。核心 310.34，包名 com.hass.yamabiko.tv，versionCode 2，
同签名覆盖安装 tv-v1、配置保留。

## 本版修复（用户电视实测反馈）

局域网导入显示的本地 IP 错误。旧逻辑随便取第一个私有地址，电视同时有
WiFi/以太网/VPN tun 时经常取错，手机打不开。

- 枚举全部接口 IPv4，排除 loopback、VPN/tun/tap/ppp/wg 等隧道接口、
  链路本地 169.254、非 RFC1918 地址、未启用接口。
- 用 ConnectivityManager 判断每个接口的传输类型（WiFi/有线/VPN）、
  是否当前默认网络、是否有 INTERNET 能力、是否已验证能上网（VALIDATED）。
- 排序：默认网络且已验证能上网最优先，其次能上网的 WiFi/有线；
  哪个 IP 能上网就推荐哪个。
- 界面列出全部候选地址（标注 WiFi/有线/能上网，★推荐第一个），
  手机连哪个网段就用哪个。
- 导入服务显式绑定 0.0.0.0，WiFi/有线任一网段进来都能接。
- 6 位验证码、5 分钟有效、导入成功自动关闭等原有设计不变。
- IP 选择纯逻辑抽到 LanIpPicker.kt，手机版下次构建同样受益。

## 自测（已跑）

- LanIpPicker 单测（android/tests/LanIpPickerTest.kt，kotlinc 编译运行）：
  tun/lo 排除、WiFi 能上网优先、有线能上网优先、链路本地/公网/down/
  wg/ppp 排除、无 CM 信息时 WiFi>有线、去重、RFC1918 判定，全部 PASS。
- TV 版构建成功（build-tv.sh），aapt2 核对包名/versionCode 2/
  versionName 310.34-android-tv2。

## 真机待验（无 TV 真机，未宣称可用）

- 电视上导入对话框列出的 WiFi IP 是否正确、★推荐是否为能上网那个；
- 手机浏览器打开推荐地址能否导入订阅、节点密码是否进来；
- 覆盖安装后原配置/节点是否保留；
- 连接出口、待机保活（同 tv-v1 待验项）。
