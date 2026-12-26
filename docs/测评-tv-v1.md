# yamabiko 安卓电视版 tv-v1（310.34-android-tv1）测评表

日期：2026-12-26。用户反馈手机版装到电视上死机、没反应，做 TV 版。
独立包名 `com.hass.yamabiko.tv`（与手机版可共存、配置互不影响），
核心仍上游 310.34，默认 look quic / www.intel.com、obfs 关、streams 开，
与手机版 v22 一致。同源码运行时 `isTv()` 分支适配，构建脚本 `android/build-tv.sh`。

## 手机版在 TV 上「死机没反应」可能原因（未实测确认）

无 TV 真机、未拿到日志，以下为代码核查的嫌疑项，逐项已修，但不能断定是哪一条：

1. 无 leanback 入口：很多 TV 启动器不显示普通 LAUNCHER 应用，或显示但打不开。
2. 启动即请求 POST_NOTIFICATIONS 权限：部分 TV ROM 权限弹窗无遥控器焦点，看起来像卡死没反应。
3. 节点卡片只有触摸手势（单击/双击/左滑），无 clickable/focusable，遥控器根本选不中；底栏、折叠标题同理。
4. 未声明 touchscreen 非必需，个别 TV 应用商店/安装器会拦截或异常。
5. 后台保活（电池优化）、未知来源安装等设置入口在 TV 上常无对应页面，点了没反应或报错。
6. 竖屏手机布局 + 小字号，电视上显示比例与可读性差（不至死机，但难用）。

## TV 版改动

- 清单：LEANBACK_LAUNCHER 入口 + 320×180 banner；touchscreen/leanback 非必需；
  横屏；去掉 POST_NOTIFICATIONS、电池优化、未知来源安装权限；不含更新安装器 provider。
- 遥控器：所有可点击控件可聚焦，聚焦放大+青绿描边+阴影；启动默认焦点落连接按钮；
  节点卡 OK 切换、长按 OK 编辑，删除走「删除当前节点」按钮；节点选择弹窗同样可聚焦。
- 字号整体放大 1.35 倍（attachBaseContext fontScale），远距离可读。
- 局域网导入：代理页「局域网导入」起一次性 HTTP 服务（随机端口+6 位验证码，5 分钟有效，
  导入成功自动关闭），手机浏览器打开电视显示的地址粘贴订阅/JSON，免电视打字；
  原粘贴导入保留。
- 检查更新在 TV 上只提示用 U 盘/ADB 装 TV 包，不下载手机版 APK。
- VPN 授权仍走系统 VpnService.prepare 弹窗，遥控器确认（真机待验）。

| 功能点 | 方法 | 结果 |
|---|---|---|
| TV APK 构建 | build-tv.sh 全量编译（kotlinc+d8+zipalign+同 keystore 签名） | BUILD_TV_OK，12MB，通过 |
| 包名/版本 | aapt2 dump badging | com.hass.yamabiko.tv、versionCode 1、310.34-android-tv1，通过 |
| leanback 入口 | aapt2 dump badging | leanback-launchable-activity 存在，banner 已打包，通过 |
| 触摸屏非必需 | aapt2 dump badging | uses-feature-not-required touchscreen，通过 |
| 权限精简 | aapt2 dump badging | 仅 INTERNET/网络状态/前台服务，无通知/电池优化/安装权限，通过 |
| 原生库 | unzip -l | arm64-v8a + armeabi-v7a libgojni.so（x86 电视盒不支持，见待验） |
| 共享代码编译 | TV 构建含全部 6 个 kt 文件 | 编译通过；手机版清单未改，手机行为除新增局域网导入按钮外不变（未重编手机版） |
| 局域网导入逻辑 | 代码核查：验证码校验、5 分钟超时、成功关服务、走现有 doImport | 通过（真机待验） |
| 焦点导航 | 代码核查 applyTvFocus 递归覆盖 + 节点列表重建后重挂 | 通过（真机待验） |
| TV 真机安装/启动 | 需真机 | 未测：U 盘或 ADB 安装后启动器能看到 yamabiko TV 横幅、打开不卡死 |
| TV 遥控器全流程 | 需真机 | 未测：方向键焦点移动高亮明显、OK 连接（VPN 授权弹窗可确认）、节点切换/长按编辑、底栏切页、开关与输入框可达 |
| TV 连接与出口 | 需真机 | 未测：导入节点后连接通、出口 IP 正常、断开/重启、锁屏/待机后服务存活 |
| 局域网导入真机 | 需真机 | 未测：手机浏览器打开地址、验证码、粘贴订阅导入成功、错误验证码被拒、超时关闭 |
| 电视盒架构 | 需真机 | 未测：arm 盒子/电视可装；x86 架构电视不支持（核心库只有 arm） |

## 安装方法

- U 盘：APK 拷到 U 盘插电视，用文件管理器打开安装（可能需在设置里允许未知来源）。
- ADB：电视开开发者模式/网络 ADB 后 `adb connect <电视IP>:5555`，
  `adb install -r yamabiko-android-tv-v1.apk`。
- 首次打开点连接按钮，系统弹 VPN 授权，遥控器选允许。
- 节点导入：代理页「局域网导入」，手机浏览器打开电视上显示的地址+验证码粘贴订阅。
