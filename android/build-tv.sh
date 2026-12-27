#!/bin/bash
# yamabiko TV 版构建（tv-v12）：与手机版同源码、同核心、同签名，
# 独立包名 com.hass.yamabiko.tv + leanback 清单，运行时 isTv() 分支适配。
set -e
export JAVA_HOME=$HOME/workspace/tools/jdk-21.0.12.1+1
export PATH=$JAVA_HOME/bin:$PATH
SDK=$HOME/workspace/tools/android-sdk
BT=$SDK/build-tools/35.0.0
AJAR=$SDK/platforms/android-34/android.jar
cd $HOME/workspace/yamabiko-android
rm -rf build-tv && mkdir -p build-tv/res build-tv/gen build-tv/classes build-tv/dex build-tv/lib/arm64-v8a build-tv/lib/armeabi-v7a build-tv/res-merged
cp -r app/src/main/res/* build-tv/res-merged/
mkdir -p build-tv/res-merged/drawable-xhdpi
cp app-tv/src/main/res/drawable-xhdpi/banner.png build-tv/res-merged/drawable-xhdpi/
$BT/aapt2 compile --dir build-tv/res-merged -o build-tv/res.zip
$BT/aapt2 link -o build-tv/app-unsigned.apk -I $AJAR --manifest app-tv/src/main/AndroidManifest.xml --custom-package com.hass.yamabiko -A app/src/main/assets --java build-tv/gen build-tv/res.zip
javac -cp $AJAR -d build-tv/classes $(find build-tv/gen -name "*.java")
mkdir -p build-tv/src && cp app/src/main/java/com/hass/yamabiko/*.kt build-tv/src/
if [ -f ipv6-server.txt ]; then
  sed -i "s|__IPV6_SERVER__|$(cat ipv6-server.txt)|g" build-tv/src/*.kt
fi
# TV 版版本号注入（源码里是手机版 v27）
sed -i 's|const val APP_VERSION = "v27"|const val APP_VERSION = "tv-v12"|' build-tv/src/Nodes.kt
sed -i 's|const val APP_VERSION_NAME = "313.05-android27"|const val APP_VERSION_NAME = "313.05-android-tv12"|' build-tv/src/Nodes.kt
$HOME/workspace/tools/kotlinc/bin/kotlinc -classpath $AJAR:aar/classes.jar:build-tv/classes -d build-tv/classes \
  build-tv/src/MainActivity.kt \
  build-tv/src/YamabikoVpnService.kt \
  build-tv/src/Nodes.kt \
  build-tv/src/NodeLogic.kt \
  build-tv/src/AutoSelectLogic.kt \
  build-tv/src/NodeConfig.kt \
  build-tv/src/Routes.kt \
  build-tv/src/ShareLink.kt \
  build-tv/src/UpdateCheck.kt \
  build-tv/src/LanIpPicker.kt \
  build-tv/src/DiagLog.kt \
  build-tv/src/WatchdogLogic.kt \
  build-tv/src/ConfigFallback.kt \
  build-tv/src/IpLeak.kt
mkdir -p build-tv/jarx && cd build-tv/jarx && unzip -qo ../../aar/classes.jar && cd ../..
$BT/d8 --min-api 26 --lib $AJAR --output build-tv/dex \
  $(find build-tv/classes build-tv/jarx -name '*.class') \
  $HOME/workspace/tools/kotlinc/lib/kotlin-stdlib.jar
cp aar/jni/arm64-v8a/libgojni.so build-tv/lib/arm64-v8a/
cp aar/jni/armeabi-v7a/libgojni.so build-tv/lib/armeabi-v7a/
cd build-tv && zip -q app-unsigned.apk -j dex/classes*.dex && zip -q -r app-unsigned.apk lib && cd ..
$BT/zipalign -f 4 build-tv/app-unsigned.apk build-tv/app-aligned.apk
mkdir -p $HOME/workspace/your_files/yamabiko
$BT/apksigner sign --ks yamabiko.keystore --ks-pass pass:yamabiko123 --key-pass pass:yamabiko123 \
  --out $HOME/workspace/your_files/yamabiko/yamabiko-android-tv-v12.apk build-tv/app-aligned.apk
echo BUILD_TV_OK
ls -lh $HOME/workspace/your_files/yamabiko/yamabiko-android-tv-v12.apk
