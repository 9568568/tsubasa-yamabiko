# 测评 tv-v9（312.25-android-tv9）

目标设备：海信 85 寸 4K 电视（VIDAA/安卓 TV 系统）。界面按 4K 大屏
远距离可读核对：TV 字号整体放大 1.35 倍（fontScale 上限 1.8），
正文 15sp→约 20sp、速率 24sp→约 32sp，85 寸 4K 远距离可读；
所有可点击控件遥控器可聚焦（聚焦放大+青绿描边），启动焦点落连接按钮。
海信 VIDAA 上 leanback 入口/banner、未知来源安装、VPN 授权弹窗
遥控器确认均待真机验证。

核心升上游 312.25，含 tv-v8 FEC 自适应修复、tv-v6 IPv6 全捕获拦截、
APP 内更新认 android-tv-vN。新增 also= 双地址；TV 独立 tun-addr
10.9.0.3/24（导入订阅 tun=10.9.0.2/24 连接时自动改 .3，与手机
同连一台服务端 -multi 不互抢）。

自测：同 v23 单测全 PASS；构建成功，aapt2 核对包名
com.hass.yamabiko.tv / versionCode 9 / 312.25-android-tv9。

未真机验证（海信 85 寸 4K）：APP 内更新 tv-v8→tv-v9、also 双地址
切换、IPv6 节点长播稳定性、出口 IP、待机保活、字号/焦点远距离实测。
