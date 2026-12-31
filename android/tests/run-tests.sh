#!/bin/bash
set -u
export JAVA_HOME=$HOME/workspace/tools/jdk-21.0.12.1+1
export PATH=$JAVA_HOME/bin:$PATH
REPO=$HOME/workspace/tsubasa-yamabiko-repo/android
SRC=$REPO/app/src/main/java/com/hass/yamabiko
AJAR=$HOME/workspace/tools/android-sdk/platforms/android-34/android.jar
KOTLINC=$HOME/workspace/tools/kotlinc/bin/kotlinc
OUT=/tmp/yamabiko-tests; rm -rf $OUT; mkdir -p $OUT
total=0; failed=0
run_test() {
  local name=$1; shift
  if ! $KOTLINC -classpath $AJAR -d $OUT/$name.jar "$@" $REPO/tests/$name.kt 2>$OUT/$name.compile.log; then
    echo "COMPILE FAIL $name"; cat $OUT/$name.compile.log; failed=1; return
  fi
  local out
  out=$(java -cp $OUT/$name.jar:$HOME/workspace/tools/kotlinc/lib/kotlin-stdlib.jar:$AJAR com.hass.yamabiko.${name}Kt 2>&1)
  local rc=$?
  local n=$(echo "$out" | grep -c '^PASS ')
  total=$((total+n))
  echo "$name: $n PASS rc=$rc $(echo "$out"|tail -1)"
  if [ $rc -ne 0 ]; then echo "$out" | grep -E 'FAIL|Exception' | head; failed=1; fi
}
run_test AutoSelectTest $SRC/AutoSelectLogic.kt
run_test ConfigFallbackTest $SRC/ConfigFallback.kt
run_test IpLeakTest $SRC/IpLeak.kt
run_test LanIpPickerTest $SRC/LanIpPicker.kt
run_test NodeLogicTest $SRC/NodeLogic.kt $SRC/Nodes.kt $SRC/ShareLink.kt
run_test PlainDefaultTest $SRC/NodeLogic.kt $SRC/Nodes.kt $SRC/ShareLink.kt
run_test ShareLinkAlsoTest $SRC/ShareLink.kt
run_test UpdateCheckTest $SRC/UpdateCheck.kt $SRC/Nodes.kt $SRC/NodeLogic.kt $SRC/ShareLink.kt
run_test WatchdogLogicTest $SRC/WatchdogLogic.kt
run_test V33LogicTest $SRC/ShareLink.kt $SRC/AutoSelectLogic.kt $SRC/V33Logic.kt
run_test MihomoYamlTest $SRC/ShareLink.kt $SRC/AutoSelectLogic.kt $SRC/V33Logic.kt $SRC/MihomoYaml.kt
echo "TOTAL PASS=$total failed=$failed"
exit $failed
