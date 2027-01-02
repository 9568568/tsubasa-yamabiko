# yamabiko on Android: building it

For using it, see [Systems: Android](../../docs/systems.md#android).

A preview, for Android 8 and later. Before a release it is gone through in an emulator (Android 16): the first
start, on and off, the ways that apps go, changes of network, always-on VPN, a crash, another VPN taking its
place, and being swiped away.

## Build

Go, Flutter, a JDK, and an Android SDK with an NDK in it (`ANDROID_HOME`):

```sh
VERSION=314.72 sh gui/android/core.sh
cd gui && flutter build apk --release --target-platform android-arm64
```

The package is signed with the key in the file that `YAMABIKO_KEYSTORE` names (alias `yamabiko`, password in
`YAMABIKO_KEYSTORE_PASSWORD`), or otherwise with this computer's debug key. A phone takes an update only if it
has the same key as the version before.

## What is where

| | |
|---|---|
| `core.sh` | binds yamabiko's core (package `mobile`) with gomobile |
| `Tunnel.kt` | the system's VPN service: makes the adapter, hands it to the core, and says when the network changes |
| `Panel.kt` | the application, with the panel from `gui/lib` |
| `Apps.kt` | which apps use the tunnel |

## What is different from a computer

- **Which apps use the tunnel** is the system's to enforce, so `app` rules are refused.
- **What goes direct** enters the core and leaves by a socket of the application's (`route.split = "client"`),
  because the system cannot leave out a country's thousands of networks.
- **The adapter's resolvers** are kept from Android's automatic encrypted DNS, so that the core sees the
  names.
- **If the process ends**, the system starts it again after a second, later if it happens often. Until then
  apps go out directly, unless the user has blocked that in Android's settings. Some makers' systems do not
  start it again, and stop it when the application is swiped away.
