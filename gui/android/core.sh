#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
#     [VERSION=313.92] sh gui/android/core.sh [OPTION OF gomobile bind ...]
#
# builds the Go core for the application, app/libs/core.aar, which says that it is VERSION. ANDROID_HOME
# says where the SDK is, with an NDK in it. Then, in gui,
#
#     flutter build apk --target-platform android-arm64
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
cp go.mod go.sum "$work" # go get has them ask for what x/mobile does
trap 'cp "$work/go.mod" "$work/go.sum" .; rm -rf "$work"' EXIT
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
go get golang.org/x/mobile/bind@latest
PATH=$(go env GOPATH)/bin:$PATH
version=$(go list -deps ./mobile | grep '/tsubasa/.*version$')
mkdir -p gui/android/app/libs
gomobile bind -target=android/arm64 -androidapi=26 -trimpath \
  -ldflags="-s -w ${VERSION:+-X $version.Version=$VERSION}" "$@" \
  -o gui/android/app/libs/core.aar ./mobile
