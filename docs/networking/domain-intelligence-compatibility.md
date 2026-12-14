# Domain Intelligence — Tested VPN/DNS Environment Compatibility
(Phase 3E.3C.1)

This records **three distinct, individually tested configurations**.
Findings are specific to the observed client builds, tunnel profiles and
WFP/DNS settings — they must NOT be generalized to every implementation
of WireGuard, sing-box, ZoogVPN or ZoltVPN. PathVeer does not modify,
disable or circumvent any third-party DNS protection or kill switch.

## 1. Original WireGuard profile (compatible)

- Adapter name previously reported as `wire` (`WireGuard Tunnel`, ifIndex 81 in 3E.3B.1 Environment B).
- DNS servers previously reported as `1.1.1.1`, `1.0.0.1` (plus IPv6 Cloudflare `2606:4700:4700::1111`, `::1001`).
- WFP state: `Block DNS outbound/inbound` filters **absent** in the captured 3E.3B.1 dump; `codex_wfp_dns_53_v4/v6` present in both compatible and incompatible captures (not the differentiator).
- **Loopback UDP/TCP port-53 delivery VERIFIED**: controlled diagnostic listener matrix (3E.3B.1 Environment B) — `127.0.0.1:53` and `127.0.0.2:53` listeners receive UDP queries; TCP connections accepted; high-port control passes.
- SharedAccess, Hyper-V, WSL and Docker remained active throughout.
- **Full Domain Intelligence acceptance PENDING** (3E.3C stopped at the activation gate under a different profile; final acceptance is prepared for this profile in `docs/networking/domain-intelligence-acceptance.md`).

## 2. ZoogVPNWireguard (incompatible)

- Adapter `ZoogVPNWireguard` (`WireGuard Tunnel`, ifIndex 81), adapter DNS previously reported as `10.20.128.1`.
- Active WireGuard DNS leak-protection WFP filters observed: `Block DNS outbound (IPv4)`, `Block DNS inbound (IPv4)`, `Allow DNS outbound/inbound (IPv4)` (and IPv6 variants), plus `Permit unrestricted … for WireGuard service` filters. In 3E.3B.1's compatible capture these `Block DNS …` filters were **absent**.
- **Loopback UDP/TCP port-53 blocked**: listener matrix — UDP `127.0.0.1:53` / `127.0.0.2:53` `listenerReceived=False`, client timeout; TCP connect `forbidden by access permissions`; port-40000 control passes.
- **Domain Intelligence activation safely refused**: the Service's activation-time local health probe could not obtain a genuine PathVeer resolver answer; Event Log `Loopback DNS transport is incompatible … Refusing NRPT activation; Windows DNS was not modified.` Zero NRPT rules, no state marker, no quarantine. Ordinary DNS restored immediately.
- No PathVeer modification of WireGuard configuration, WFP filters or DNS leak protections.

## 3. ZoltVPN / sing-box (incompatible)

- ZoltVPN bundled sing-box 1.12.12 (`FlyFrogLLC\Happ\tun\sing-box.exe`), `CyberPort` = `sing-tun` Wintun adapter, `172.19.0.1/30`.
- Configuration: `auto_route=true`, `strict_route=true`, `stack=gvisor`; route rules `{"protocol":"dns","action":"hijack-dns"}` and `{"port":53,"action":"hijack-dns"}`; DNS servers `doh-google`/`doh-quad9`/`bootstrap`, `final=doh-google`, `strategy=ipv4_only`; WFP filters `sing-tun (…)`, `ZoltVPN kill switch: dns outside tunnel (udp)/(tcp)`.
- **Loopback UDP/TCP port-53 intercepted or blocked**: raw application port-53 queries stealth-dropped; TCP connect forbidden; Dnscache-originated queries redirected onto the TUN (packet-level evidence in 3E.3B/3E.3B.1); port-40000 control passes.
- **Domain Intelligence activation safely refused** (activation gate / no takeover); SharedAccess, Hyper-V, WSL and Docker were rejected as the cause by controlled comparative testing.
- No PathVeer modification of sing-box, ZoltVPN, WFP or kill-switch configuration.

## Interpretation rules

- PathVeer's DNS architecture (loopback:53 resolver + single-nameserver NRPT + independent watchdog) is **compatible with the original WireGuard profile** and was never shown to require disabling SharedAccess, Hyper-V, WSL or Docker.
- Compatibility is a property of the **active DNS protection configuration**, not of the VPN brand. A client that installs DNS-blocking WFP filters or hijacks port 53 will cause the activation gate to decline takeover safely.
- No claims are made about untested WireGuard/sing-box builds, profiles or configurations.
