# yamabiko TV tv-v7 测评（APP 内更新）

## 背景
tv-v1 设计时 TV 版检查更新只提示 U 盘/ADB：`checkUpdate()` 对电视直接 Toast 返回，
且 TV 清单无 `REQUEST_INSTALL_PACKAGES`、无 UpdateFileProvider，
更新解析只认手机版 `android-vN`。用户要求直接在 APP 上更新。

## 改动
- `UpdateCheck.parseReleases(json, tv)`：TV 版认 `android-tv-vN`、手机版认 `android-vN`，互不串包；
  `parseTagVersion` 支持 `tv-vN` / `android-tv-vN`（此前 tv-v6 解析为 0）。
- `MainActivity.checkUpdate` 去掉 TV 拦截，TV 与手机走同一链路：查 GitHub Releases →
  弹窗（遥控器可确认）→ 下载 APK → 系统安装器覆盖安装、配置保留。
- 安装器 content URI authority 改为 `$packageName.updatefiles`（TV 包名不同，旧硬编码会串到手机版）。
- TV 清单加 `REQUEST_INSTALL_PACKAGES` + UpdateFileProvider
  （authorities `com.hass.yamabiko.tv.updatefiles`）。首次更新系统可能要求允许
  「安装未知应用」，按弹窗去设置允许后回来再点检查更新。

## 自测
- UpdateCheckTest 单测 9 项全过（版本解析、TV/手机各认各的标签与 APK、不串包）。
- 构建成功；aapt2 核对包名 com.hass.yamabiko.tv、versionCode 7、
  REQUEST_INSTALL_PACKAGES 权限、provider 存在；签名证书与 tv-v6 一致（同签名覆盖）。

## 过渡说明（重要）
已装的 tv-v5/tv-v6 没有 APP 内更新能力（被旧代码拦住），升到 tv-v7 仍需 U 盘或 ADB
覆盖装一次；装上 tv-v7 后，后续版本可在 APP 内检查更新直接升级。

## 待真机验证
- tv-v7 上点「检查更新」：已是最新提示正确；将来 tv-v8 发布后能弹窗下载安装。
- TV ROM 未知来源授权页遥控器可操作；安装器确认页焦点正常。
