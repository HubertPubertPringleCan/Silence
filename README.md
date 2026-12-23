# Silence

A privacy identity hub for Linux: one identity per site. Each gets a unique email alias, a unique
strong password kept in an open-source vault, and optionally a VPN (with an IP-change kill switch)
and an isolated browser profile. A dashboard shows which aliases leaked or were sold.

## Download (Linux x86_64)

[![Download Silence for Linux](https://img.shields.io/github/v/release/HubertPubertPringleCan/Silence?sort=semver&label=Download%20for%20Linux&style=for-the-badge&color=6e8bff)](https://github.com/HubertPubertPringleCan/Silence/releases/latest/download/Silence-Linux-x86_64.AppImage)

The button shows the newest version and always downloads it. After that Silence updates itself
(Setup → Updates). Older versions are on the [releases page](https://github.com/HubertPubertPringleCan/Silence/releases).

```bash
chmod +x Silence-Linux-x86_64.AppImage
./Silence-Linux-x86_64.AppImage
```

The same file runs the command line: `./Silence-Linux-x86_64.AppImage cli --help`.

Building from source, the command line, the browser extension and the config file are described
in [app/README.md](app/README.md).
