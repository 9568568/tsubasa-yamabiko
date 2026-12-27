#!/bin/bash
set -e
export JAVA_HOME=$HOME/workspace/tools/jdk-21.0.12.1+1
export PATH=$JAVA_HOME/bin:$PATH
SDK=$HOME/workspace/tools/android-sdk
BT=$SDK/build-tools/35.0.0
AJAR=$SDK/platforms/android-34/android.jar
cd $HOME/workspace/yamabiko-android
rm -rf build && mkdir -p build/res build/gen build/classes build/dex build/lib/arm64-v8a build/lib/armeabi-v7a
$BT/aapt2 compile --dir app/src/main/res -o build/res.zip 2>/dev/null || echo "" > build/empty.txt
$BT/aapt2 link -o build/app-unsigned.apk -I $AJAR --manifest app/src/main/AndroidManifest.xml -A app/src/main/assets --java build/gen build/res.zip
javac -cp $AJAR -d build/classes $(find build/gen -name "*.java")
# 本地注入预置 IPv6 节点地址（ipv6-server.txt 不进公开仓库，源码只有占位符）
mkdir -p build/src && cp app/src/main/java/com/hass/yamabiko/*.kt build/src/
if [ -f ipv6-server.txt ]; then
  sed -i "s|__IPV6_SERVER__|$(cat ipv6-server.txt)|g" build/src/*.kt
fi
$HOME/workspace/tools/kotlinc/bin/kotlinc -classpath $AJAR:aar/classes.jar:build/classes -d build/classes \
  build/src/MainActivity.kt \
  build/src/YamabikoVpnService.kt \
  build/src/Nodes.kt \
  build/src/NodeLogic.kt \
  build/src/AutoSelectLogic.kt \
  build/src/NodeConfig.kt \
  build/src/Routes.kt \
  build/src/ShareLink.kt \
  build/src/UpdateCheck.kt \
  build/src/LanIpPicker.kt \
  build/src/DiagLog.kt \
  build/src/WatchdogLogic.kt \
  build/src/ConfigFallback.kt \
  build/src/IpLeak.kt
# dex: app classes + gomobile classes + kotlin stdlib
mkdir -p build/jarx && cd build/jarx && unzip -qo ../../aar/classes.jar && cd ../..
$BT/d8 --min-api 26 --lib $AJAR --output build/dex \
  $(find build/classes build/jarx -name '*.class') \
  $HOME/workspace/tools/kotlinc/lib/kotlin-stdlib.jar
cp aar/jni/arm64-v8a/libgojni.so build/lib/arm64-v8a/
cp aar/jni/armeabi-v7a/libgojni.so build/lib/armeabi-v7a/
cd build && zip -q app-unsigned.apk -j dex/classes*.dex && zip -q -r app-unsigned.apk lib && cd ..
$BT/zipalign -f 4 build/app-unsigned.apk build/app-aligned.apk
if [ ! -f yamabiko.keystore ]; then
  keytool -genkeypair -keystore yamabiko.keystore -alias yamabiko -keyalg RSA -keysize 2048 \
    -validity 10000 -storepass yamabiko123 -keypass yamabiko123 -dname "CN=hass, O=personal, C=CN"
fi
mkdir -p $HOME/workspace/your_files/yamabiko
$BT/apksigner sign --ks yamabiko.keystore --ks-pass pass:yamabiko123 --key-pass pass:yamabiko123 \
  --out $HOME/workspace/your_files/yamabiko/yamabiko-android-v27.apk build/app-aligned.apk
echo BUILD_OK
ls -lh $HOME/workspace/your_files/yamabiko/yamabiko-android-v27.apk
