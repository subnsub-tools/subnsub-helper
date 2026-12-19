#!/bin/sh
# The phone's screen host (src/) into screen.dex, as androidprobe/build.sh: javac against android.jar, then d8.
# Needs JDK 17 and the Android SDK (build-tools 33, platforms android-33); run on m1.
set -eu
cd "$(dirname "$0")"
SDK=${ANDROID_SDK:-$HOME/Library/Android/sdk}
JAR=$SDK/platforms/android-33/android.jar
D8=$SDK/build-tools/33.0.2/d8
JAVA_HOME=${JAVA_HOME:-$(/usr/libexec/java_home -v 17)}
export JAVA_HOME
rm -rf build && mkdir -p build/classes
"$JAVA_HOME/bin/javac" --release 8 -Xlint:-options -cp "$JAR" -d build/classes $(find src -name '*.java')
"$D8" --release --min-api 26 --lib "$JAR" --output build $(find build/classes -name '*.class')
cp build/classes.dex screen.dex
rm -rf build
ls -l screen.dex
