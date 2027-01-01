# yamabiko on Android

**State: a preview. It has run in an emulator (Android 16), and little on phones yet.** For Android 8 and later. It is the
desktop's panel with the system's VPN, so that every application's traffic goes through the tunnel, and goes on when
the panel is not in front. A release has it for phones with an ARM processor of 64 bits, as
`yamabiko-VERSION-android-arm64.apk`; for any other it is built from here ([below](#build)).

Tried there: a link opened from elsewhere, the first start, turning it on and off; the ways that applications go, by what
arrives where; a change of network, and a start without one; the process ended by the system, swept away or
crashed; another VPN application taking its place; the system's always-on VPN, and a start of the phone with it.

## What it is made of

- **The core** is yamabiko's own (package `mobile`), as on iOS, bound with gomobile by `core.sh`. It says what the adapter
  is to have. Here it is given the adapter itself (`AttachTun`), and reads and writes it.
- **`Tunnel.kt`** is the system's VPN service. It has the system make that adapter, and tells the core when the phone goes
  out by another network.
- **`Panel.kt`** is the application: the panel in `gui/lib`, and what that asks of the system.
- **`Apps.kt`** is which applications go into the tunnel.

## What is different here

- **Which applications go into the tunnel** is chosen in Settings, Tunnel: all, only those that are ticked, or all but them.
  The system sees to it. It holds from when that page is left, and cuts the connections that are open then. Rules about
  programs (`app == ...`) are for a desktop; a configuration with one is refused.
- **What goes direct** goes in to the core and out again by a socket of the application's (`route.split = "client"`). The
  system could leave networks out by itself from Android 13 on, but not a country's thousands.
- **A phone asks a resolver by TLS if it has that** ("Private DNS", automatic), and the names desk would hear of no name.
  The resolvers that the adapter has are kept from that, and are asked in the clear, into the tunnel. One that you have
  named in the system's settings is asked as you have set it; the names are taken from the connections then.
- **Fake-TCP needs rights that no application has.** A server that is set to it is spoken with over UDP.
- **If the process ends**, for want of memory or by a fault, the system begins it again after a second, and later if it does so again
  and again. Until then what the applications open goes out by the phone's own address. The system can see to that as well:
  in its settings, Network & internet, VPN, yamabiko: *Always-on VPN* has it there after a start of the phone too, and *Block
  connections without VPN* lets nothing out beside it, also while it is turned off in the panel. An application that is
  left out of the tunnel has no network at all then.
- From Android 13 on the notification that turns the tunnel off is seen only if yamabiko's notifications are allowed in the
  system's settings.

## Build

With Go, Flutter, a JDK and an Android SDK that has an NDK in it (`ANDROID_HOME`):

```sh
VERSION=314.67 sh gui/android/core.sh
cd gui && flutter build apk --release --target-platform android-arm64
```

It is signed with the key in the file that `YAMABIKO_KEYSTORE` names (its alias is `yamabiko`, its password in
`YAMABIKO_KEYSTORE_PASSWORD`), and else with the machine's own debug key. A phone takes a new one over the one that it has only
if both have the same.
