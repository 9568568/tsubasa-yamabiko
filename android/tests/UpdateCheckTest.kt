package com.hass.yamabiko

fun checkU(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 版本解析：手机版与 TV 版
    checkU("parse v22", UpdateCheck.parseTagVersion("v22") == 22)
    checkU("parse android-v22", UpdateCheck.parseTagVersion("android-v22") == 22)
    checkU("parse tv-v7", UpdateCheck.parseTagVersion("tv-v7") == 7)
    checkU("parse android-tv-v7", UpdateCheck.parseTagVersion("android-tv-v7") == 7)
    checkU("parse junk", UpdateCheck.parseTagVersion("desktop-310.34") == null)

    val json = """
    [{"tag_name":"android-tv-v7","name":"TV v7","draft":false,"prerelease":false,
      "body":"tv notes","assets":[{"browser_download_url":"https://github.com/9568568/tsubasa-yamabiko/releases/download/android-tv-v7/yamabiko-android-tv-v7.apk"}]},
     {"tag_name":"android-tv-v6","name":"TV v6","draft":false,"prerelease":false,"body":"",
      "assets":[{"browser_download_url":"https://github.com/9568568/tsubasa-yamabiko/releases/download/android-tv-v6/yamabiko-android-tv-v6.apk"}]},
     {"tag_name":"android-v22","name":"phone v22","draft":false,"prerelease":false,"body":"",
      "assets":[{"browser_download_url":"https://github.com/9568568/tsubasa-yamabiko/releases/download/android-v22/yamabiko-android-v22.apk"}]}]
    """.trimIndent()

    // TV 版只认 android-tv-vN，取最大且 APK 是 TV 包
    val tv = UpdateCheck.parseReleases(json, tv = true)
    checkU("tv picks tv-v7", tv?.version == 7 && tv.tag == "android-tv-v7")
    checkU("tv apk is tv apk", tv?.apkName == "yamabiko-android-tv-v7.apk")
    checkU("tv v7 newer than v6", UpdateCheck.isNewer(7, 6) && !UpdateCheck.isNewer(7, 7))

    // 手机版只认 android-vN，不串 TV 包
    val phone = UpdateCheck.parseReleases(json, tv = false)
    checkU("phone picks v22", phone?.version == 22 && phone.apkName == "yamabiko-android-v22.apk")

    // v33 回归：长 body（真实 Release 说明数千字带转义）不得栈溢出
    val longBody = "说明\\n".repeat(3000) + "尾"
    val longJson = """[{"tag_name": "android-v33", "name": "v33", "draft": false,
        "prerelease": false, "body": "$longBody",
        "assets": [{"browser_download_url":
        "https://github.com/9568568/tsubasa-yamabiko/releases/download/android-v33/yamabiko-android-v33.apk"}]}]"""
    val longInfo = UpdateCheck.parseReleases(longJson, tv = false)
    checkU("long body no stack overflow",
        longInfo?.version == 33 && longInfo.apkName == "yamabiko-android-v33.apk" &&
            longInfo.notes.isNotEmpty())
    println("ALL PASS")
}
