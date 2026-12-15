// Core importance order (the operator's ruling, 2026-12-10): core tabs and core
// lists start from the most important cores — the everyday engines
// first, the niche/legacy ones last. Cores not listed here (future
// additions) sort after the known ones, alphabetically by name/id, so
// a new core never jumps the queue by accident.
export const CORE_IMPORTANCE_ORDER: string[] = [
  "xray",        // Xray-core
  "sing-box",
  "wireguard",   // WireGuard + AmneziaWG family
  "veilway",
  "hysteria2-apernet", // Hysteria2 standalone (apernet)
  "openvpn",
  "webproxy",    // Web Proxy
  "mtproto",     // MTProto Proxy
  "telegram-web", // Telegram WEB proxy
  "openconnect",
  "strongswan",  // IPsec
  "ssh",         // SSH Tunnel
  "mieru",
  "trusttunnel",
];

const rank = new Map(CORE_IMPORTANCE_ORDER.map((id, i) => [id, i]));

/** Stable importance sort for anything carrying a core id (+name). */
export function sortCoresByImportance<T extends { id: string; name?: string }>(
  cores: readonly T[],
): T[] {
  return [...cores].sort((a, b) => {
    const ra = rank.get(a.id);
    const rb = rank.get(b.id);
    if (ra !== undefined && rb !== undefined) return ra - rb;
    if (ra !== undefined) return -1;
    if (rb !== undefined) return 1;
    return (a.name || a.id).localeCompare(b.name || b.id);
  });
}
