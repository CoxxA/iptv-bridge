# Changelog

All notable changes to **iptv-bridge** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-29

### Added
- Cross-platform universal IPTV L2/L3 network gateway engine (`Linux`, `macOS`, `Docker`, plus `Windows` STB extractor).
- Six-layer decoupled architecture: External Controller REST + SSE API (`/api/v1/*`), `external-ui` hot-swappable frontend, `-tags no_webui` headless builds, OS HAL (`Platform`), pluggable `Dialer` registry, pluggable `Option60Encoder` registry, and unified `PacketSource`.
- `PPPoE` dialer with early-LCP buffering (fixes macOS 66µs PADT bug on out-of-order LCP/PADS), PAP/CHAP auth, randomized `Host-Uniq` & `Magic Number`, and LCP Echo dead-peer detection.
- `IPoE` (DHCPv4) client supporting zero-knowledge raw Option 60/12/55/61/125 replay, pluggable `Option60Encoder` (`raw`, `exec`), T1/T2 lease renewal, and automatic RFC 3442 Option 121 / Microsoft Option 249 classless static route installation.
- `Static` / `Bridge` mode for pre-dialed ONTs or static multicast subnets.
- Full 802.1Q VLAN tagging/untagging (`vlan_id: 0..4094`) across dialers, forwarding, and extractor.
- IGMPv2 automatic membership tracking and immediate response to ISP IGMPv2 General & Group-Specific Queries (`0x11`).
- Built-in zero-dependency single-NIC STB cloner (`extract` CLI & Web UI) supporting live capture and offline `.pcap` / `.pcapng` import.
- Zero-config first-run Setup Wizard and modern dark/light Web Console (`embed.FS`).
- `doctor --redact` privacy-safe diagnostic report generator, `service` (`launchd` / `systemd`) manager, `docker-compose.yml` stack with `rtp2httpd`, VitePress documentation site, and GoReleaser multi-platform release automation.
