package com.theslugger.yamabiko.data

/**
 * Curated preset of common international, AI, developer, browser, and Google Play apps proxied via
 * `VpnService.Builder.addAllowedApplication` in Rule Mode under the default `PROXY_SELECTED`
 * (whitelist proxy) mode. All unselected apps — including any domestic or obscure local apps —
 * stay 100% natively direct at the Android kernel UID level.
 */
object CommonProxyApps {
    val packages: Set<String> = linkedSetOf(
        // 浏览器
        "com.android.chrome",                        // Chrome
        "com.chrome.beta",                           // Chrome Beta
        "com.chrome.dev",                            // Chrome Dev
        "com.chrome.canary",                         // Chrome Canary
        "org.mozilla.firefox",                       // Firefox
        "org.mozilla.fenix",                         // Firefox Nightly
        "com.microsoft.emmx",                        // Microsoft Edge
        "com.brave.browser",                         // Brave
        "com.opera.browser",                         // Opera
        "com.duckduckgo.mobile.android",             // DuckDuckGo
        "com.vivaldi.browser",                       // Vivaldi
        "com.kiwibrowser.browser",                   // Kiwi Browser
        "mark.via.gp",                               // Via (Play)
        // Google 核心服务与全家桶（Play 商店与登录依赖 GMS / GSF）
        "com.android.vending",                       // Google Play 商店
        "com.google.android.gms",                    // Google Play 服务
        "com.google.android.gsf",                    // Google 服务框架
        "com.google.android.googlequicksearchbox",   // Google
        "com.google.android.gm",                     // Gmail
        "com.google.android.apps.maps",              // Google 地图
        "com.google.android.apps.photos",            // Google 相册
        "com.google.android.apps.docs",              // Google 云端硬盘
        "com.google.android.apps.docs.editors.docs", // Google 文档
        "com.google.android.apps.docs.editors.sheets", // Google 表格
        "com.google.android.apps.docs.editors.slides", // Google 幻灯片
        "com.google.android.apps.translate",         // Google 翻译
        "com.google.android.calendar",               // Google 日历
        "com.google.android.apps.authenticator2",    // Google 身份验证器
        "com.google.android.keep",                   // Google Keep
        "com.google.android.apps.tachyon",           // Google Meet
        "com.google.android.apps.magazines",         // Google 新闻
        "com.google.android.apps.googlevoice",       // Google Voice
        // AI 助手
        "com.openai.chatgpt",                        // ChatGPT
        "com.anthropic.claude",                      // Claude
        "com.google.android.apps.bard",              // Gemini
        "ai.perplexity.app.android",                 // Perplexity
        "ai.x.grok",                                 // Grok
        "com.poe.android",                           // Poe
        "com.microsoft.copilot",                     // Microsoft Copilot
        "ai.character.app",                          // Character.AI
        // 社交通讯与社区
        "org.telegram.messenger",                    // Telegram
        "org.telegram.messenger.web",                // Telegram Direct
        "org.thunderdog.challegram",                 // Telegram X
        "tw.nekomimi.nekogram",                      // Nekogram
        "com.radolyn.ayugram",                       // AyuGram
        "com.twitter.android",                       // X (Twitter)
        "com.twitter.android.lite",                  // X Lite
        "com.instagram.android",                     // Instagram
        "com.instagram.barcelona",                   // Threads
        "com.facebook.katana",                       // Facebook
        "com.facebook.orca",                         // Messenger
        "com.whatsapp",                              // WhatsApp
        "com.whatsapp.w4b",                          // WhatsApp Business
        "jp.naver.line.android",                     // LINE
        "com.discord",                               // Discord
        "com.reddit.frontpage",                      // Reddit
        "org.thoughtcrime.securesms",                // Signal
        "com.snapchat.android",                      // Snapchat
        "xyz.blueskyweb.app",                        // Bluesky
        "org.joinmastodon.android",                  // Mastodon
        "com.pinterest",                             // Pinterest
        "com.quora.android",                         // Quora
        "com.linkedin.android",                      // LinkedIn
        "com.tumblr",                                // Tumblr
        "com.Slack",                                 // Slack
        // 影音、流媒体与二次元
        "com.google.android.youtube",                // YouTube
        "com.google.android.apps.youtube.music",     // YouTube Music
        "app.revanced.android.youtube",              // YouTube ReVanced
        "com.zhiliaoapp.musically",                  // TikTok (国际版)
        "com.ss.android.ugc.trill",                  // TikTok (亚洲版)
        "com.netflix.mediaclient",                   // Netflix
        "com.spotify.music",                         // Spotify
        "com.disney.disneyplus",                     // Disney+
        "tv.twitch.android.app",                     // Twitch
        "com.amazon.avod.thirdpartyclient",          // Prime Video
        "com.wbd.stream",                            // Max (HBO)
        "com.apple.android.music",                   // Apple Music
        "com.soundcloud.android",                    // SoundCloud
        "jp.pxv.android",                            // Pixiv
        "com.bstar.intl",                            // Bilibili 国际版
        "com.crunchyroll.crunchyroid",               // Crunchyroll
        "tw.com.gamer.android.animad",               // 巴哈姆特动画疯
        // 开发、效率、测速、阅读与国际生态
        "com.github.android",                        // GitHub
        "com.termux",                                // Termux
        "notion.id",                                 // Notion
        "md.obsidian",                               // Obsidian
        "com.medium.reader",                         // Medium
        "org.wikipedia",                             // Wikipedia
        "com.dropbox.android",                       // Dropbox
        "com.microsoft.skydrive",                    // OneDrive
        "ch.protonmail.android",                     // Proton Mail
        "com.microsoft.teams",                       // Microsoft Teams
        "us.zoom.videomeetings",                     // Zoom
        "org.zwanoo.android.speedtest",              // Speedtest by Ookla
        "com.valvesoftware.android.steam.community", // Steam
        "com.roblox.client",                         // Roblox
        "com.tradingview.tradingviewapp",            // TradingView
        "com.binance.dev",                           // Binance
        "com.okinc.okex.gp",                         // OKX
        "com.bybit.app"                              // Bybit
    )
}
