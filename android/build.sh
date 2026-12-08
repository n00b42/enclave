#!/usr/bin/env bash
# Build the Android app. Toolchains come from the environment (system defaults
# below); nothing is downloaded into the project. Gradle keeps its own
# distribution and dependency cache in ~/.gradle.
#
#   ./build.sh                    → app/build/outputs/apk/release/app-release.apk
#   ./build.sh assembleDebug      (any Gradle task)
set -euo pipefail

export ANDROID_HOME="${ANDROID_HOME:-/opt/android/sdk}"
export JAVA_HOME="${JAVA_HOME:-/opt/android-studio/jbr}"

if [ ! -d "$ANDROID_HOME/platforms" ]; then
  echo "Android SDK not found at $ANDROID_HOME. Set ANDROID_HOME." >&2
  exit 1
fi
if [ ! -x "$JAVA_HOME/bin/java" ]; then
  echo "JDK not found at $JAVA_HOME. Set JAVA_HOME (JDK 17 or 21)." >&2
  exit 1
fi

cd "$(dirname "$0")"
has_task=false
for arg in "$@"; do [[ $arg == -* ]] || has_task=true; done
$has_task || set -- assembleRelease "$@"
exec ./gradlew "$@"
