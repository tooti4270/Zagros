// Inbounds — visual list + the hybrid inbound form (preset shelf +
// one scrolling form with Form | JSON | Targets tabs). The form maps a
// structured spec through the studio service (preview → apply).
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Check, CheckCircle2, ChevronDown, Copy, Loader2, Pencil, Plus, RotateCw, Sparkles, Trash2, Waypoints, X, XCircle } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "../components/feedback";
import { ConfirmDialog, Dialog } from "../components/overlays";
import { Badge, Button, Card, CardHeader, EmptyState, Field, Input, Select, Skeleton, Switch, Textarea } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { formatBytes, formatNumber, useDigits } from "../lib/format";
import { copyText } from "../lib/clipboard";
import { CORE_IMPORTANCE_ORDER, sortCoresByImportance } from "../lib/coreOrder";
import { useT, type Key } from "../lib/i18n";
import { useUI } from "../stores/ui";
import type { CoreView, InboundCatalogGroup, NodeList } from "../lib/types";

// Dynamic wizard blueprint — fetched per core from the backend
// (GET /zagros/cores/{id}/wizard-schema): protocols × transports × securities
// × fields. NOTHING is hardcoded here anymore; switching cores changes the
// entire flow (the fixed-list complaint, fixed at the source).
interface WizardField {
  key: string; label: string; type: "string" | "int" | "bool" | "select" | "multiselect" | "password" | "textarea" | "file";
  required?: boolean; default?: string | number | boolean | string[];
  options?: string[]; placeholder?: string; help?: string;
  /** schema-driven UX grouping: which
   *  panel the field belongs to — the stepper renders groups, not a flat
   *  wall. "headers" joins for the transport verb/header depth. */
  section?: string; // general|transport|headers|tls|reality|certificate|advanced|protocol|obfuscation|masquerade
  /** {sibling key: allowed values} — the field applies (is shown AND
   *  submitted) only while every listed sibling holds an allowed value,
   *  e.g. the RAW/TCP camouflage facts only under header_type = http. */
  depends_on?: Record<string, string[]>;
}
interface WizardSecurity { id: string; label: string; fields: WizardField[] }
interface WizardTransport { id: string; label: string; securities: WizardSecurity[] }
interface WizardProtocol {
  id: string; label: string; default_port: number; fixed_port?: boolean;
  availability?: "supported" | "unsupported" | "environment_limited" | "not_installed" | "not_applicable";
  reason?: string | null;
  security_class?: string | null;
  transports: WizardTransport[];
}
interface WizardSchema { core_id: string; protocols: WizardProtocol[] }

interface InboundRow { tag: string; protocol: string; listen?: string; port: number | string; [k: string]: unknown }

// --------------------------------------------------------------------- //
// Inbounds surface — the operator's approved v3 design (replaces the Block C
// unified grouped table): one TAB per core; a tab carries ONLY the
// core's name and a small status dot (no meta lines under the name).
// Inside the selected tab: a stats strip of exactly 4 boxes (core
// status / core version / inbound count / total core traffic), a
// toolbar (search within THIS core's inbounds, restart-core, and an
// add-inbound button pre-scoped to the selected core) and a clean
// table — tag / protocol / port / traffic / active / actions. The
// all-empty security column is gone.
// Sample-4 additions (the operator's approved inbounds-expand sample): the tab
// row shows the first VISIBLE_TAB_COUNT cores; when more cores exist,
// a «نمایش همه هسته‌ها» pill at the end of the row expands the rest as
// additional in-page tab rows (no dropdown, no hidden scroll), and
// picking one of the extra cores moves it into the visible row and
// collapses the expander. For cores declaring more than one protocol
// (the family cores: WireGuard+AmneziaWG, sing-box's Hysteria2/TUIC/
// AnyTLS, IPsec's IKEv2/GRE, SoftEther's members…), protocol chips
// above the table filter the rows by protocol. The chip list is driven
// by the core's DECLARED protocol list (CoreView.protocols, served
// from the driver metadata) — never a hardcoded page-side list — so a
// protocol a driver gains appears here automatically. NO per-inbound user counts and NO
// online-users figure anywhere on this page: online is counted per
// unique user on the Overview/Clients surfaces, never derived from
// inbounds. Data stays on the SAME unified catalog
// (GET /zagros/inbounds); creation/edit/clone stay on the per-core
// Studio wizard, delete on the per-core endpoint, and the Hosts page's
// rhost layer is untouched.
//
// Honesty notes (where the mock meets the engine, stated plainly):
// * per-inbound traffic — usage is accounted per USER (the usage
//   journal), never per inbound, so no exact per-inbound split exists.
//   The traffic cell shows the core's real total ONLY when the core
//   has exactly one inbound (attribution is then exact); otherwise it
//   shows "—" rather than a fabricated split.
// * active switch — every catalog row is live in the core's effective
//   configuration by construction (the catalog yields no entries for
//   stopped/disabled cores) and the engine has no per-inbound disable
//   flag, so the switch renders the true state (on) as non-interactive;
//   removing an inbound is the delete action.
// --------------------------------------------------------------------- //

interface CatalogRow {
  core_id: string; core_name: string;
  tag: string; protocol: string | null; port: number | null;
  security_class?: string | null;
}

// In-panel inbound self-test («درست ساختم؟»): the panel itself verifies
// core running + port listening + protocol handshake server-side and
// answers green, or red with a plain-Persian reason. Runs automatically
// after create/edit and on demand from each row's Test button.
interface SelfTestCheck {
  key: string; ok: boolean; label_fa: string; label_en: string; detail: string;
}
interface SelfTestResult {
  ok: boolean | null; status: string; core_id: string; tag: string;
  protocol: string | null; port: number | null; depth: string;
  message_fa: string; message_en: string;
  reason_fa: string; reason_en: string;
  checks: SelfTestCheck[];
}

// Sample-4 tab row: how many core tabs sit in the visible row before
// the «نمایش همه هسته‌ها» expander takes the rest.
const VISIBLE_TAB_COUNT = 6;

// Presentation-only display names for protocol ids (the chip LIST is
// data-driven from the core's declared protocols; this map only
// prettifies known ids, unknown ids render as-is).
const PROTOCOL_LABELS: Record<string, string> = {
  wireguard: "WireGuard", amneziawg: "AmneziaWG",
  hysteria2: "Hysteria2", tuic: "TUIC", anytls: "AnyTLS", shadowtls: "ShadowTLS v3", snell: "Snell v5",
  ikev2: "IKEv2", gre: "GRE",
  vless: "VLESS", vmess: "VMess", trojan: "Trojan", shadowsocks: "Shadowsocks",
  naive: "NaiveProxy", masque: "MASQUE", hysteria: "Hysteria2 (Xray)",
  tunnel: "Tunnel", tun: "TUN", mixed: "Mixed",
  sstp: "SSTP", l2tp: "L2TP/IPsec", l2tp_raw: "L2TP (raw)", softether: "Native",
  ovpn: "OpenVPN", mtproto: "MTProto", web: "Telegram WEB", ssh: "SSH", pptp: "PPTP",
  http: "HTTP", socks5: "SOCKS5",
  "udp-obfs": "udp-obfs", ws: "ws", tls: "tls", fronted: "fronted",
};
// Hysteria2 exists on TWO cores (sing-box built-in vs the standalone
// apernet daemon) — the chip must say which one this tab serves.
const protocolLabel = (p: string, coreId?: string) => {
  if (p.toLowerCase() === "hysteria2") {
    if (coreId === "hysteria2-apernet") return "Hysteria2 · apernet";
    if (coreId === "sing-box") return "Hysteria2 · sing-box";
  }
  return PROTOCOL_LABELS[p.toLowerCase()] ?? p;
};

export default function Inbounds() {
  const t = useT();
  const locale = useUI((s) => s.locale);
  const digits = useDigits();
  const qc = useQueryClient();
  const [coreId, setCoreId] = useState<string>("");
  const [form, setForm] = useState<null | {
    coreId: string; mode: "create" | "edit" | "clone";
    row?: InboundRow; preset?: PresetChoice; nonce: number;
  }>(null);
  const [shelfOpen, setShelfOpen] = useState(false);
  const [pending, setPending] = useState<null | { coreId: string; mode: "edit" | "clone"; tag: string }>(null);
  const [deleteFor, setDeleteFor] = useState<null | { coreId: string; tag: string; fromForm?: boolean }>(null);
  const [search, setSearch] = useState("");
  // sample-4: expander state, the operator-facing tab order (picking an
  // extra core promotes it into the visible row), and the family-chip
  // protocol filter ("" = all protocols of the selected core).
  const [tabsExpanded, setTabsExpanded] = useState(false);
  const [tabOrder, setTabOrder] = useState<string[]>([]);
  const [protocolFilter, setProtocolFilter] = useState("");
  // self-test: last result per core:tag (row chip), the banner result,
  // and which inbound is being tested right now
  const [selfTests, setSelfTests] = useState<Record<string, SelfTestResult>>({});
  const [selfTestBanner, setSelfTestBanner] = useState<SelfTestResult | null>(null);
  const [selfTesting, setSelfTesting] = useState<string>("");

  const runSelfTest = async (coreId: string, tag: string, waitSeconds = 3) => {
    const key = `${coreId}:${tag}`;
    setSelfTesting(key);
    try {
      const result = await api.post<SelfTestResult>("/zagros/inbounds/self-test", {
        core_id: coreId, tag, wait_seconds: waitSeconds,
      });
      setSelfTests((prev) => ({ ...prev, [key]: result }));
      setSelfTestBanner(result);
      return result;
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
      return null;
    } finally {
      setSelfTesting("");
    }
  };

  const cores = useQuery({
    queryKey: ["zagros", "cores"],
    queryFn: () => api.get<{ cores: CoreView[] }>("/zagros/cores"),
  });
  const catalog = useQuery({
    queryKey: ["zagros", "inbounds-catalog"],
    queryFn: () => api.get<{ groups: InboundCatalogGroup[] }>("/zagros/inbounds"),
  });
  // REAL per-core user-traffic totals (usage journal + legacy xray
  // rollup) — the same source the Cores page presents as core traffic.
  const traffic = useQuery({
    queryKey: ["zagros", "cores-traffic"],
    queryFn: () => api.get<{ totals: Record<string, { uplink_bytes: number; downlink_bytes: number; total_bytes: number }> }>("/zagros/cores/traffic/totals"),
  });
  const groups = catalog.data?.groups ?? [];

  // one tab per ENABLED core (the catalog's own axis: a core that is not
  // enabled yields no inbounds), plus any catalog group whose core is
  // missing from the cores list (defensive — never hide real inbounds).
  const tabCores = useMemo(() => {
    const list = (cores.data?.cores ?? []).filter((c) => c.enabled !== false);
    const seen = new Set(list.map((c) => c.id));
    const extra = groups
      .filter((g) => !seen.has(g.core_id))
      .map((g) => ({ id: g.core_id, name: g.name, state: "", enabled: true } as CoreView));
    // importance order (operator decision, 2026-12-10): most important cores first
    return sortCoresByImportance([...list, ...extra]);
  }, [cores.data, groups]);
  const effectiveCore = coreId && tabCores.some((c) => c.id === coreId)
    ? coreId
    : tabCores[0]?.id || "";
  const selectedCore = tabCores.find((c) => c.id === effectiveCore) ?? null;

  // sample-4 tab order: the operator's promoted order first (ids that
  // still exist), then any cores the order does not know yet, in the
  // catalog's own order. The visible row is the first VISIBLE_TAB_COUNT
  // of this list; the rest live behind the expander.
  const orderedTabCores = useMemo(() => {
    const byId = new Map(tabCores.map((c) => [c.id, c]));
    const promoted = tabOrder.filter((id) => byId.has(id)).map((id) => byId.get(id)!);
    const rest = tabCores.filter((c) => !tabOrder.includes(c.id));
    return [...promoted, ...rest];
  }, [tabCores, tabOrder]);
  const visibleTabCores = orderedTabCores.slice(0, VISIBLE_TAB_COUNT);
  const hasExtraTabs = orderedTabCores.length > VISIBLE_TAB_COUNT;
  // collapsed: the visible row — but the SELECTED core's tab is always
  // rendered, even if a data change moved it behind the expander.
  const renderedTabCores = tabsExpanded || visibleTabCores.some((c) => c.id === effectiveCore)
    ? (tabsExpanded ? orderedTabCores : visibleTabCores)
    : [...visibleTabCores, ...orderedTabCores.filter((c) => c.id === effectiveCore)];

  // wizard capability is a FUNCTION of the core (dynamic, from the
  // backend's own metadata — never hardcode a per-core assumption here)
  const coreById = useMemo(
    () => new Map((cores.data?.cores ?? []).map((c) => [c.id, c])),
    [cores.data]);
  const wizardCapableFor = (id: string) =>
    (coreById.get(id)?.studio_inbounds_path ?? null) != null;
  const wizardCapable = wizardCapableFor(effectiveCore);
  // every wizard-capable core, importance-ordered; their blueprints
  // feed the form's core selector and scoped protocol list (cached)
  const wizardCores = useMemo(
    () => sortCoresByImportance((cores.data?.cores ?? []).filter(
      (c) => c.enabled !== false && (c.studio_inbounds_path ?? null) != null)),
    [cores.data]);
  const schemaQueries = useQueries({
    queries: wizardCores.map((c) => ({
      queryKey: ["zagros", "wizard-schema", c.id],
      queryFn: () => api.get<WizardSchema>(`/zagros/cores/${c.id}/wizard-schema`),
      retry: false, staleTime: 600000,
    })),
  });
  const schemas = useMemo(() => {
    const map = new Map<string, WizardSchema | undefined>();
    wizardCores.forEach((c, i) => map.set(c.id, schemaQueries[i]?.data));
    return map;
  }, [wizardCores, schemaQueries]);
  const schemasLoading = schemaQueries.some((q) => q.isLoading);
  const openCreate = (preset?: PresetChoice) => {
    const coreId = preset?.coreId
      ?? (wizardCapable ? effectiveCore : wizardCores[0]?.id ?? effectiveCore);
    setShelfOpen(false);
    setForm({ coreId, mode: "create", preset, nonce: Date.now() });
  };

  const allRows = useMemo<CatalogRow[]>(() => groups.flatMap((g) =>
    (g.inbounds ?? []).map((entry) => ({
      core_id: g.core_id, core_name: g.name, tag: entry.tag,
      protocol: entry.protocol, port: entry.port,
      security_class: entry.security_class,
    }))), [groups]);

  const coreRows = useMemo(
    () => allRows.filter((r) => r.core_id === effectiveCore),
    [allRows, effectiveCore]);

  // family chips: the selected core's DECLARED protocol list (driver
  // metadata via /zagros/cores — the same payload this page already
  // consumes). Chips render only for multi-protocol cores.
  const familyProtocols = useMemo(
    () => coreById.get(effectiveCore)?.protocols ?? [],
    [coreById, effectiveCore]);
  const showChips = familyProtocols.length > 1;

  const visibleRows = useMemo(() => {
    let rows = coreRows;
    if (protocolFilter) {
      rows = rows.filter((r) =>
        String(r.protocol ?? "").toLowerCase() === protocolFilter.toLowerCase());
    }
    const needle = search.trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter((r) =>
      r.tag.toLowerCase().includes(needle) ||
      String(r.protocol ?? "").toLowerCase().includes(needle));
  }, [coreRows, search, protocolFilter]);

  const coreTraffic = traffic.data?.totals?.[effectiveCore] ?? null;
  // exact per-inbound attribution exists only for a single-inbound core
  const inboundTraffic = coreRows.length === 1 && coreTraffic
    ? formatBytes(coreTraffic.total_bytes, digits)
    : null;

  const stateDot = (state: string) =>
    state === "running" ? "bg-ok" : state === "error" ? "bg-danger" : "bg-content-3";
  const stateLabel = (core: CoreView) =>
    core.state === "running" ? t("common.running")
    : core.state === "stopped" ? t("common.stopped")
    : (core.state || "—");

  // the studio raw document of the ACTION core feeds edit/clone rows
  const actionCore = pending?.coreId ?? form?.coreId ?? effectiveCore;
  const raw = useQuery({
    queryKey: ["zagros", "studio", "raw", actionCore],
    queryFn: () => api.get<{ core_id: string; json: string }>(`/zagros/studio/${actionCore}/raw`),
    enabled: !!actionCore,
  });
  const rawInbounds = useMemo<InboundRow[]>(() => {
    if (!raw.data?.json) return [];
    try {
      const doc = JSON.parse(raw.data.json) as { inbounds?: InboundRow[] };
      return Array.isArray(doc.inbounds) ? doc.inbounds : [];
    } catch { return []; }
  }, [raw.data]);

  useEffect(() => {
    if (!pending) return;
    const row = rawInbounds.find((i) => i.tag === pending.tag);
    if (row) {
      setForm({ coreId: pending.coreId, mode: pending.mode, row, nonce: Date.now() });
      setPending(null);
    }
  }, [pending, rawInbounds]);

  const invalidateAll = (core: string) => {
    qc.invalidateQueries({ queryKey: ["zagros", "inbounds-catalog"] });
    qc.invalidateQueries({ queryKey: ["zagros", "studio", "raw", core] });
    qc.invalidateQueries({ queryKey: ["inbounds"] });
  };

  const restartCore = useMutation({
    mutationFn: (id: string) => api.post<{ ok: boolean; state: string }>(`/zagros/cores/${id}/restart`),
    onSuccess: (_res, id) => {
      toast.ok(`${t("restart")} — ${id}`);
      qc.invalidateQueries({ queryKey: ["zagros", "cores"] });
      qc.invalidateQueries({ queryKey: ["zagros", "inbounds-catalog"] });
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  // delete by STABLE IDENTITY (core + tag) via the dedicated endpoint —
  // the old flow computed an INDEX off a possibly-stale snapshot and
  // removed a positional patch, which could delete the WRONG inbound.
  const removeInbound = useMutation({
    mutationFn: (target: { coreId: string; tag: string; fromForm?: boolean }) =>
      api.delete<{ ok: boolean; deleted: string }>(
        `/zagros/studio/${target.coreId}/wizard/inbound/${encodeURIComponent(target.tag)}`),
    onSuccess: (res, target) => {
      toast.ok(res?.ok === false ? t("common.error") : t("common.deleted"));
      setDeleteFor(null);
      if (target.fromForm) setForm(null);
      invalidateAll(target.coreId);
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  const selectTab = (id: string) => {
    setCoreId(id); setSearch(""); setProtocolFilter("");
    // sample-4: picking a core from behind the expander moves it into
    // the visible row (just before the last visible slot) and the
    // expander collapses — the picked tab stays in sight.
    const idx = orderedTabCores.findIndex((c) => c.id === id);
    if (idx >= VISIBLE_TAB_COUNT) {
      const next = orderedTabCores.map((c) => c.id);
      next.splice(idx, 1);
      next.splice(VISIBLE_TAB_COUNT - 1, 0, id);
      setTabOrder(next);
    }
    setTabsExpanded(false);
  };

  return (
    <div className="space-y-4 animate-fade-up">
      <h1 className="flex items-center gap-2 text-lg font-bold tracking-tight">
        <Waypoints size={18} className="text-brand" />{t("nav.inbounds")}
      </h1>

      {!effectiveCore ? (
        <Card><EmptyState title={t("Install a core first")} hint={t("Inbounds live inside a core's configuration document.")} /></Card>
      ) : (
        <>
          {/* core tabs — name + status dot ONLY, no meta lines.
              Sample-4: the first VISIBLE_TAB_COUNT cores sit in the
              visible row; the «نمایش همه هسته‌ها» pill at the end opens
              the remaining cores as extra in-page rows (flex-wrap —
              never a dropdown, never hidden horizontal scroll). */}
          <div className="flex flex-wrap items-center gap-1 border-b border-border" role="tablist">
            {renderedTabCores.map((c) => {
              const active = c.id === effectiveCore;
              return (
                <button key={c.id} role="tab" aria-selected={active}
                  onClick={() => selectTab(c.id)}
                  className={`relative flex items-center gap-2 whitespace-nowrap px-3.5 py-2.5 text-sm font-semibold transition-colors ${
                    active ? "text-brand" : "text-content-3 hover:text-content-2"}`}>
                  <span className={`h-[7px] w-[7px] shrink-0 rounded-full ${stateDot(c.state)}`} />
                  {c.name || c.id}
                  {active && <span className="absolute inset-x-3 bottom-0 h-0.5 rounded bg-brand" />}
                </button>
              );
            })}
            {hasExtraTabs && (
              // overflow indicator (operator decision, 2026-12-10): a clear chevron
              // pill pinned to the tab bar's end edge, carrying the
              // hidden-core count, so it is obvious more cores exist
              // behind it. Clicking expands/collapses the extra rows.
              <button type="button" aria-expanded={tabsExpanded}
                aria-label={tabsExpanded ? t("common.close") : t("inbounds.showAllCores")}
                onClick={() => setTabsExpanded((v) => !v)}
                className="ms-auto mb-1 flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-brand/40 bg-brand-soft px-3 py-1.5 text-xs font-bold text-brand shadow-sm transition-colors hover:border-brand">
                {tabsExpanded ? t("common.close") : t("inbounds.showAllCores")}
                {!tabsExpanded && (
                  <span className="rounded-full bg-brand px-1.5 py-px text-[10px] font-bold leading-4 text-white tabular-nums">
                    +{formatNumber(orderedTabCores.length - VISIBLE_TAB_COUNT, digits)}
                  </span>
                )}
                <ChevronDown size={14} strokeWidth={2.75}
                  className={`transition-transform duration-200 ${tabsExpanded ? "rotate-180" : "animate-bounce"}`} />
              </button>
            )}
          </div>

          <Card className="space-y-3 p-3.5">
            {/* stats strip — exactly 4 boxes */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded-lg border border-border bg-surface-2 px-2.5 py-2">
                <p className="text-[11px] text-content-3">{t("inbounds.coreStatus")}</p>
                <p className="mt-0.5 flex items-center gap-1.5 text-sm font-bold">
                  <span className={`h-[7px] w-[7px] shrink-0 rounded-full ${stateDot(selectedCore?.state ?? "")}`} />
                  {selectedCore ? stateLabel(selectedCore) : "—"}
                  {selectedCore?.health ? <span className="text-[11px] font-medium text-content-3">· {selectedCore.health}</span> : null}
                </p>
              </div>
              <div className="rounded-lg border border-border bg-surface-2 px-2.5 py-2">
                <p className="text-[11px] text-content-3">{t("inbounds.coreVersion")}</p>
                <p className="mt-0.5 text-sm font-bold tabular-nums" dir="ltr">{selectedCore?.core_version ?? "—"}</p>
              </div>
              <div className="rounded-lg border border-border bg-surface-2 px-2.5 py-2">
                <p className="text-[11px] text-content-3">{t("inbounds.count")}</p>
                <p className="mt-0.5 text-sm font-bold tabular-nums">{formatNumber(coreRows.length, digits)}</p>
              </div>
              <div className="rounded-lg border border-border bg-surface-2 px-2.5 py-2">
                <p className="text-[11px] text-content-3">{t("inbounds.coreTraffic")}</p>
                <p className="mt-0.5 text-sm font-bold tabular-nums">
                  {coreTraffic ? formatBytes(coreTraffic.total_bytes, digits) : "—"}
                </p>
              </div>
            </div>

            {/* family protocol chips — only for cores declaring more
                than one protocol; driven by the core's declared
                protocol list, filtering the table by protocol */}
            {showChips && (
              <div className="flex flex-wrap gap-1.5">
                <button type="button"
                  onClick={() => setProtocolFilter("")}
                  className={`whitespace-nowrap rounded-full border px-3 py-1.5 text-xs font-semibold transition-colors ${
                    protocolFilter === ""
                      ? "border-brand bg-brand/10 text-brand"
                      : "border-border bg-surface-2 text-content-3 hover:text-content-2"}`}>
                  {t("inbounds.chipAll")}
                </button>
                {familyProtocols.map((p) => (
                  <button key={p} type="button"
                    onClick={() => setProtocolFilter(p)}
                    className={`whitespace-nowrap rounded-full border px-3 py-1.5 text-xs font-semibold transition-colors ${
                      protocolFilter.toLowerCase() === p.toLowerCase()
                        ? "border-brand bg-brand/10 text-brand"
                        : "border-border bg-surface-2 text-content-3 hover:text-content-2"}`}>
                    {protocolLabel(p, effectiveCore)}
                  </button>
                ))}
              </div>
            )}

            {/* toolbar — search in this core / restart core / add inbound */}
            <div className="flex flex-wrap items-center gap-2">
              <Input value={search} placeholder={t("inbounds.searchInCore")} className="min-w-52 flex-1"
                onChange={(e) => setSearch(e.target.value)} />
              <Button variant="secondary" size="sm"
                onClick={() => restartCore.mutate(effectiveCore)}
                loading={restartCore.isPending}>
                <RotateCw size={13} />{t("restart")}
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setShelfOpen(true)}
                disabled={wizardCores.length === 0}>
                <Sparkles size={13} />{t("inbounds.fromPreset")}
              </Button>
              <Button size="sm" onClick={() => openCreate()}
                disabled={wizardCores.length === 0}>
                <Plus size={13} />{t("inbounds.form.addTitle")}
              </Button>
            </div>

            {/* self-test verdict banner: big green confirmation or red
                with the plain reason + the individual checks */}
            {selfTesting && !selfTestBanner && (
              <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 py-2.5 text-sm font-semibold">
                <Loader2 size={16} className="animate-spin text-brand" />
                {t("inbounds.selfTesting")}
              </div>
            )}
            {selfTestBanner && (
              <div role="status" className={`rounded-lg border px-3 py-2.5 ${
                selfTestBanner.ok === true
                  ? "border-ok/50 bg-ok-soft"
                  : selfTestBanner.ok === false
                    ? "border-danger/50 bg-danger-soft"
                    : "border-warn/50 bg-warn-soft"}`}>
                <div className="flex items-start gap-2">
                  {selfTestBanner.ok === true
                    ? <CheckCircle2 size={20} className="mt-0.5 shrink-0 text-ok" />
                    : selfTestBanner.ok === false
                      ? <XCircle size={20} className="mt-0.5 shrink-0 text-danger" />
                      : <Activity size={20} className="mt-0.5 shrink-0 text-warn" />}
                  <div className="min-w-0 flex-1">
                    <p className={`text-sm font-bold ${
                      selfTestBanner.ok === true ? "text-ok"
                      : selfTestBanner.ok === false ? "text-danger" : "text-warn"}`}>
                      {locale === "fa" ? selfTestBanner.message_fa : selfTestBanner.message_en}
                    </p>
                    <p className="mt-0.5 text-[13px] leading-6 text-content-2">
                      {locale === "fa" ? selfTestBanner.reason_fa : selfTestBanner.reason_en}
                    </p>
                    {selfTestBanner.checks.length > 0 && (
                      <ul className="mt-1.5 space-y-0.5">
                        {selfTestBanner.checks.map((check) => (
                          <li key={check.key} className="flex items-center gap-1.5 text-xs text-content-2">
                            {check.ok
                              ? <Check size={13} className="shrink-0 text-ok" />
                              : <X size={13} className="shrink-0 text-danger" />}
                            <span>{locale === "fa" ? check.label_fa : check.label_en}</span>
                            {check.detail && (
                              <span className="text-content-3" dir="ltr">{check.detail}</span>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <span className="flex shrink-0 items-center gap-1">
                    <Button variant="ghost" size="sm"
                      loading={selfTesting === `${selfTestBanner.core_id}:${selfTestBanner.tag}`}
                      onClick={() => runSelfTest(selfTestBanner.core_id, selfTestBanner.tag)}>
                      <RotateCw size={13} />{t("inbounds.selfTestAgain")}
                    </Button>
                    <Button variant="ghost" size="icon" aria-label={t("common.close")}
                      onClick={() => setSelfTestBanner(null)}>
                      <X size={14} />
                    </Button>
                  </span>
                </div>
              </div>
            )}

            {catalog.isLoading ? (
              <Skeleton className="h-64" />
            ) : coreRows.length === 0 ? (
              <EmptyState title={t("inbounds.emptyCore")}
                hint={wizardCapable
                  ? t("inbounds.emptyCoreHint")
                  : "This core does not expose studio inbounds, so no wizard is offered for it."}
                action={wizardCapable
                  ? <Button size="sm" onClick={() => openCreate()}><Plus size={13} />{t("inbounds.createFirst")}</Button>
                  : undefined} />
            ) : visibleRows.length === 0 ? (
              <EmptyState title={t("inbounds.noMatch")} hint={t("inbounds.noMatchHint")} />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[640px] text-sm">
                  <thead>
                    <tr className="border-b border-border text-start text-[11px] uppercase tracking-wide text-content-3">
                      <th className="px-3 py-2.5 font-semibold">{t("inbounds.tag")}</th>
                      <th className="px-3 py-2.5 font-semibold">{t("inbounds.protocol")}</th>
                      <th className="px-3 py-2.5 font-semibold">{t("inbounds.port")}</th>
                      <th className="px-3 py-2.5 font-semibold">{t("traffic")}</th>
                      <th className="px-3 py-2.5 font-semibold">{t("inbounds.active")}</th>
                      <th className="px-3 py-2.5" />
                    </tr>
                  </thead>
                  <tbody>
                    {visibleRows.map((row) => (
                      <tr key={`${row.core_id}:${row.tag}`} className="border-b border-border/60 last:border-0">
                        <td className="px-3 py-2">
                          <span className="font-medium" dir="ltr">{row.tag}</span>
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={row.security_class === "legacy_insecure" ? "danger" : "muted"}>
                            {row.protocol ?? "—"}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 tabular-nums" dir="ltr">
                          {row.port ?? "—"}
                        </td>
                        <td className="px-3 py-2 tabular-nums">
                          {inboundTraffic ?? "—"}
                        </td>
                        <td className="px-3 py-2">
                          <span title={t("inbounds.activeHint")} className="inline-flex">
                            <Switch checked onChange={() => undefined} disabled
                              label={t("inbounds.active")} />
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          <span className="flex items-center justify-end gap-0.5">
                            {selfTests[`${row.core_id}:${row.tag}`] && (
                              <Badge tone={
                                selfTests[`${row.core_id}:${row.tag}`].ok === true ? "ok"
                                : selfTests[`${row.core_id}:${row.tag}`].ok === false ? "danger"
                                : "warn"}>
                                {selfTests[`${row.core_id}:${row.tag}`].ok === true
                                  ? <CheckCircle2 size={12} />
                                  : selfTests[`${row.core_id}:${row.tag}`].ok === false
                                    ? <XCircle size={12} />
                                    : <Activity size={12} />}
                                {t("inbounds.selfTest")}
                              </Badge>
                            )}
                            <Button variant="ghost" size="sm"
                              aria-label={`${t("inbounds.selfTest")} ${row.tag}`}
                              title={t("inbounds.selfTestHint")}
                              loading={selfTesting === `${row.core_id}:${row.tag}`}
                              onClick={() => runSelfTest(row.core_id, row.tag)}>
                              <Activity size={13} />{t("inbounds.selfTest")}
                            </Button>
                            {wizardCapableFor(row.core_id) && (
                              <>
                                <Button variant="ghost" size="icon"
                                  aria-label={t("edit {tag}", { tag: row.tag })}
                                  title={t("edit this inbound through the wizard")}
                                  onClick={() => setPending({ coreId: row.core_id, mode: "edit", tag: row.tag })}>
                                  <Pencil size={13} />
                                </Button>
                                <Button variant="ghost" size="icon"
                                  aria-label={t("clone {tag}", { tag: row.tag })}
                                  title={t("clone into a new inbound")}
                                  onClick={() => setPending({ coreId: row.core_id, mode: "clone", tag: row.tag })}>
                                  <Copy size={13} />
                                </Button>
                              </>
                            )}
                            <Button variant="ghost" size="icon"
                              aria-label={t("remove {tag}", { tag: row.tag })}
                              onClick={() => setDeleteFor({ coreId: row.core_id, tag: row.tag })}>
                              <Trash2 size={14} />
                            </Button>
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}

      {shelfOpen && (
        <PresetShelf cores={wizardCores} schemas={schemas}
          onClose={() => setShelfOpen(false)}
          onPick={(preset) => openCreate(preset)} />
      )}

      {form && (
        <InboundFormDialog key={form.nonce}
          cores={wizardCores} schemas={schemas} schemasLoading={schemasLoading}
          existingTags={Object.fromEntries(wizardCores.map((c) => [
            c.id, allRows.filter((r) => r.core_id === c.id).map((r) => r.tag),
          ]))}
          mode={form.mode} initialCoreId={form.coreId}
          initial={form.row} preset={form.preset}
          onClose={() => setForm(null)}
          onDeleteRequest={(coreId, tag) => setDeleteFor({ coreId, tag, fromForm: true })}
          onDone={(coreId, tag) => {
            setForm(null);
            invalidateAll(coreId);
            qc.invalidateQueries({ queryKey: ["zagros", "studio", coreId, "inbound-targets"] });
            // «درست ساختم؟» — prove it right away: switch to the core's
            // tab and run the self-test while the core restarts
            setCoreId(coreId);
            setSelfTestBanner(null);
            if (tag) void runSelfTest(coreId, tag, 12);
          }} />
      )}

      <ConfirmDialog
        open={!!deleteFor}
        onClose={() => setDeleteFor(null)}
        onConfirm={() => deleteFor && removeInbound.mutate(deleteFor)}
        title={t("inbounds.deleteTitle", { tag: deleteFor?.tag ?? "" })}
        body={t("inbounds.deleteBody")}
        danger
        loading={removeInbound.isPending}
      />
    </div>
  );
}

// --------------------------------------------------------------------- //
// Hybrid inbound form (the operator's approved sample, 2026-12-10): a preset
// shelf + ONE scrolling form (jump chips, every section open) with
// Form | JSON | Targets tabs. The spec-building / preview / submit
// logic is the old wizard's, unchanged: cert-source modes, depends_on,
// schema defaults in the payload, editing_tag, the double-submit
// guard and the preview gate all behave exactly as before — only the
// shape around them changed. The form always has one core context
// (selected tab, preset, or the inbound being edited/cloned); its
// protocol dropdown lists ONLY that core's protocols.
// --------------------------------------------------------------------- //

interface WizardPreviewResult { valid: boolean; errors: string[]; diff?: string | null }

interface PresetChoice {
  coreId: string; protoId: string; transportId?: string; securityId?: string;
  tag: string; port: number; fields: Record<string, string | string[]>;
  nameKey: Key;
  /** generic all-protocol entries carry their literal label instead */
  nameLabel?: string;
}

const PRESET_CORE_LABEL: Record<string, string> = {
  xray: "Xray-core", veilway: "Veilway", "sing-box": "sing-box",
  wireguard: "WireGuard", openvpn: "OpenVPN", webproxy: "GOST",
  "hysteria2-apernet": "Hysteria2 · apernet",
};

interface PresetDef {
  id: string; coreId: string; protoId: string;
  build: () => Omit<PresetChoice, "nameKey">;
}

// The six approved presets. A preset CREATES NOTHING — it only opens
// the form prefilled (core / protocol / transport / security / fields /
// tag / port) for the operator to review and save.
const PRESETS: PresetDef[] = [
  {
    id: "vlessReality", coreId: "xray", protoId: "vless",
    build: () => ({
      coreId: "xray", protoId: "vless", transportId: "tcp", securityId: "reality",
      tag: "vless-reality", port: 443,
      fields: { sni: "www.microsoft.com", flow: "xtls-rprx-vision" },
    }),
  },
  {
    id: "openvpn", coreId: "openvpn", protoId: "ovpn",
    build: () => ({
      coreId: "openvpn", protoId: "ovpn",
      tag: "openvpn", port: 1194,
      fields: { mtu: "1280", dns: "1.1.1.1" },
    }),
  },
  {
    id: "veilwayGaming", coreId: "veilway", protoId: "udp-obfs",
    build: () => ({
      coreId: "veilway", protoId: "udp-obfs",
      tag: "veilway-gaming", port: 443,
      fields: { mtu: "1320", dns: "1.1.1.1", padding_profile: "gaming-minimal" },
    }),
  },
  {
    id: "hysteria2", coreId: "sing-box", protoId: "hysteria2",
    build: () => ({
      coreId: "sing-box", protoId: "hysteria2", transportId: "quic", securityId: "tls",
      tag: "hysteria2", port: 443,
      // the schema's obfs field IS the salamander password — a fresh
      // random one, never a guessable literal
      fields: { sni: "www.bing.com", obfs: randomSecret() },
    }),
  },
  {
    // standalone apernet daemon, gaming shape: UDP 443, salamander
    // obfs on (auto password), NO bandwidth caps, masquerade face.
    // The collision guard refuses 443 while sing-box Hysteria2 (or
    // anything else) already holds it — never steals a live port.
    id: "hy2ApernetGaming", coreId: "hysteria2-apernet", protoId: "hysteria2",
    build: () => ({
      coreId: "hysteria2-apernet", protoId: "hysteria2",
      transportId: "quic", securityId: "none",
      tag: "hy2-apernet-gaming", port: 443,
      fields: {
        sni: "www.bing.com", obfs_mode: "salamander",
        cert_mode: "self-signed", up_mbps: "0", down_mbps: "0",
        masquerade: "https://www.bing.com",
      },
    }),
  },
  {
    id: "amneziawg", coreId: "wireguard", protoId: "amneziawg",
    build: () => ({
      coreId: "wireguard", protoId: "amneziawg",
      tag: "amneziawg", port: 51820,
      fields: { mtu: "1320", dns: "1.1.1.1" },
    }),
  },
  {
    id: "vlessWs", coreId: "xray", protoId: "vless",
    build: () => ({
      coreId: "xray", protoId: "vless", transportId: "ws", securityId: "tls",
      tag: "vless-ws", port: 443,
      fields: { path: "/ws" },
    }),
  },
  {
    id: "webproxy", coreId: "webproxy", protoId: "http",
    build: () => ({
      coreId: "webproxy", protoId: "http",
      tag: "webproxy-8080", port: 8080,
      fields: { protocols: ["http", "socks5"], port_count: "100" },
    }),
  },
];

function randomSecret(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Persian field labels keyed by schema field key (the schema's own
// English label stays the en-locale text and the fallback for keys
// this map does not know yet). Tech terms (SNI / MTU / DNS / REALITY…)
// stay English by design.
const FIELD_LABELS_FA: Record<string, string> = {
  address: "ساب‌نت تانل (Address)", allowed_ips: "AllowedIPs پیش‌فرض هر دستگاه",
  alpn: "ALPN", auth: "احراز هویت", auth_mode: "روش احراز هویت",
  authentication: "احراز هویت", authority: "authority (اختیاری)",
  banner: "بنر", ca_certificate: "گواهی CA (PEM، اختیاری)",
  certificate: "گواهی (PEM)", certificate_key: "کلید خصوصی (PEM)",
  certificate_key_path: "مسیر فایل کلید خصوصی روی سرور",
  certificate_path: "مسیر فایل گواهی روی سرور",
  cipher: "رمزنگاری داده", cipher_fallback: "رمزنگاری جایگزین",
  compression: "فشرده‌سازی", congestion: "کنترل ازدحام",
  congestion_control: "کنترل ازدحام", decoy_origin: "سایت طعمه (decoy)",
  dns: "DNS", down_mbps: "سقف دانلود (Mbps)",
  encryption: "رمزنگاری", endpoint: "هاست عمومی (endpoint)",
  extra_directives: "دستورهای اضافه server.conf",
  faketls_domain: "دامنه FakeTLS", fingerprint: "اثر انگشت کلاینت",
  flow: "Flow", h1: "H1 — هدر جادویی (شروع)", h2: "H2 — هدر جادویی (پاسخ)",
  h3: "H3 — هدر جادویی (کوکی)", h4: "H4 — هدر جادویی (داده)",
  handshake_custom_host: "سایت هندشیک دستی (جای لیست را می‌گیرد)",
  handshake_host: "سایت هندشیک (چهره‌ای که کلاینت می‌بیند)",
  handshake_port: "پورت سایت هندشیک", header_type: "هدر RAW/TCP",
  headers: "هدرهای اضافه (هر خط: Name: value)", host: "هدر Host",
  hostname: "نام میزبان TLS (نام DNS)", http_method: "متد HTTP",
  internet_exposure_ack: "تأیید در معرض اینترنت بودن",
  ipsec_psk: "کلید از پیش‌اشتراکی IPsec (PSK)", ipv6: "IPv6",
  jc: "Jc — تعداد پاکت‌های اضافه", jmax: "Jmax — حداکثر اندازه پاکت اضافه",
  jmin: "Jmin — حداقل اندازه پاکت اضافه",
  keepalive_hi: "Keepalive تا (ثانیه، 0 = پروفایل)",
  keepalive_lo: "Keepalive از (ثانیه، 0 = پروفایل)",
  legacy_risk_ack: "پذیرش خطر پروتکل قدیمی", listen: "آدرس شنود",
  masquerade: "آدرس ماسک (masquerade)",
  cert_mode: "گواهی TLS", masquerade_file: "پوشه‌ای که سرو شود",
  masquerade_headers: "هدرهای پاسخ (هر خط: Name: value)",
  masquerade_insecure: "رد کردن بررسی گواهی سایت آینه‌ای",
  masquerade_rewrite_host: "بازنویسی Host به سایت آینه‌ای",
  masquerade_status_code: "کد وضعیت پاسخ", masquerade_string: "بدنه پاسخ",
  masquerade_type: "نوع ماسک (سایت طعمه)", masquerade_url: "سایتی که آینه شود",
  max_sessions: "حداکثر نشست هم‌زمان", method: "روش رمزنگاری",
  mode: "حالت", mode_classic: "حالت کلاسیک", mode_faketls: "حالت FakeTLS",
  mode_secure: "حالت امن", mtu: "MTU", multi_mode: "multiMode (جریان جدا)",
  naive_network: "سیم (wire)", netmask: "نت‌مسک تانل",
  network: "شبکه", obfs: "رمز مبهم‌ساز (obfs)", obfs_host: "هاست مبهم‌ساز",
  obfs_mode: "مبهم‌سازی", padding_profile: "حالت پدینگ",
  padding_scheme: "طرح پدینگ", password: "رمز عبور", path: "مسیر",
  persistent_keepalive: "PersistentKeepalive (ثانیه)",
  port_count: "بازه پورت کاربران", preshared_keys: "کلید از پیش‌اشتراکی هر دستگاه",
  private_key: "کلید خصوصی سرور (خالی = همان قبلی)",
  protocols: "پروتکل‌های سرو‌شده", public_key: "کلید عمومی",
  realm: "قلمرو احراز هویت (realm، اختیاری)",
  redirect_gateway: "هدایت گیت‌وی پیش‌فرض",
  request_headers: "هدرهای درخواست (هر خط: Name: value)",
  response_headers: "هدرهای پاسخ (هر خط: Name: value)",
  response_reason: "عبارت دلیل پاسخ", response_status: "کد وضعیت پاسخ",
  s1: "S1 — اندازه اضافه پاکت شروع", s2: "S2 — اندازه اضافه پاکت پاسخ",
  s3: "S3 — اندازه اضافه پاکت کوکی (۳٫۱)", s4: "S4 — اندازه اضافه پاکت داده (۳٫۱)",
  i1: "I1 — پاکت امضا (۳٫۱)", i2: "I2 — پاکت امضا (۳٫۱)",
  i3: "I3 — پاکت امضا (۳٫۱)", i4: "I4 — پاکت امضا (۳٫۱)",
  i5: "I5 — پاکت امضا (۳٫۱)",
  awg_preset: "پروفایل AmneziaWG",
  header_protection_key: "کلید محافظ هدر HeaderProtectionKey (۳٫۱، خالی = خودکار/قبلی)",
  content_padding_addition: "پدینگ اضافه داده ContentPaddingAddition (۳٫۱)",
  random_trailers: "دنباله تصادفی RandomTrailers (۳٫۱)",
  disable_cookies: "غیرفعال کردن کوکی DisableCookies (۳٫۱)",
  security_class: "کلاس امنیت", service_name: "نام سرویس gRPC",
  sftp: "SFTP", shell: "دسترسی شل", sni: "دامنه مقصد (SNI)",
  strict_mode: "حالت سخت‌گیرانه (ضد پروب)", subnet: "ساب‌نت تانل (شبکه IPv4)",
  target_port: "پورت مقصد", topology: "توپولوژی", transport: "ترنسپورت",
  tti: "TTI (میلی‌ثانیه)", up_mbps: "سقف آپلود (Mbps)",
  username: "نام کاربری", zero_rtt: "هندشیک 0-RTT",
  full_tunnel: "تانل کامل (همه ترافیک کلاینت از اینجا)",
  max_same_clients: "حداکثر نشست هم‌زمان هر کاربر",
  nat_port: "پورت NAT-T (ثابت)", local: "نقطه محلی (IP عمومی این سرور)",
  remote: "نقطه راه دور (IP عمومی طرف مقابل)",
  tunnel_local: "آدرس تانل این سمت (IPv4/prefix)",
  tunnel_remote: "آدرس تانل سمت مقابل (IPv4/prefix)",
  ipsec_protect: "محافظت با IPsec (حالت ترنسپورت)",
  vless_encryption: "رمزنگاری VLESS (Encryption)",
  vless_encryption_ticket: "عمر تیکت 0-RTT (ثانیه)",
  vless_decryption: "رشته decryption (خالی = خودکار، موقع ویرایش می‌ماند)",
  vless_encryption_client: "رشته encryption کلاینت (فقط برای ML-KEM)",
  xdrive_service: "سرویس ذخیره‌سازی",
  xdrive_remote_folder: "پوشه / پیشوند راه دور",
  xdrive_secret1: "راز ۱", xdrive_secret2: "راز ۲",
  xdrive_secret3: "راز ۳ (برای s3/template اختیاری)",
  xdrive_s3_endpoint: "نقطه پایانی S3", xdrive_s3_bucket: "باکت S3",
  xdrive_s3_region: "منطقه S3",
  xdrive_s3_path_style: "آدرس‌دهی path-style در S3",
  xdrive_template: "JSON قالب (put/get/delete/list)",
  xdrive_segment_bytes: "اندازه سگمنت (بایت)",
  xdrive_flush_interval_ms: "بازه flush (میلی‌ثانیه)",
  xdrive_poll_interval_ms: "بازه poll (میلی‌ثانیه)",
  xdrive_max_poll_interval_ms: "حداکثر بازه poll (میلی‌ثانیه)",
  xdrive_eager_window_ms: "پنجره eager (میلی‌ثانیه)",
  xdrive_concurrency: "هم‌زمانی (concurrency)",
};

// Persian help lines for the everyday knobs; fields without one show
// no help in fa (never an English wall), the schema help in en.
const FIELD_HELP_FA: Record<string, string> = {
  sni: "سایتی که ترافیک شبیهش می‌شود؛ باید TLS 1.3 داشته باشد.",
  flow: "برای بیشتر کلاینت‌ها Vision بهترین است.",
  mtu: "1320 روی خط پرنوسان پایدارتر است.",
  dns: "DNS کاربران این اینباند از اینجا رد می‌شود.",
  padding_profile: "گیمینگ نوسان را کمتر می‌کند؛ مخفی‌کاری شناسایی را سخت‌تر.",
  path: "مسیر روی دامنه.",
  host: "هاستی که کلاینت در هندشیک می‌بیند.",
  obfs: "مبهم‌ساز salamander؛ خالی یعنی خاموش.",
  up_mbps: "خالی یا 0 یعنی بدون سقف؛ سقف اشتباه خودش گلوگاه می‌شود.",
  down_mbps: "خالی یا 0 یعنی بدون سقف؛ سقف اشتباه خودش گلوگاه می‌شود.",
  port_count: "هر کاربر یک پورت از این بازه می‌گیرد؛ HTTP و SOCKS5 هر دو فعال‌اند.",
  protocols: "هر دو یعنی یک پورت، خودش HTTP و SOCKS5 را تشخیص می‌دهد.",
  fingerprint: "مرورگری که هندشیک TLS شبیهش می‌شود.",
  public_key: "خالی بگذار تا موقع ساخت خودکار ساخته شود.",
  header_type: "http یعنی شنونده خودش را شبیه سرور HTTP جا می‌زند.",
  service_name: "نام سرویسی که کلاینت صدا می‌زند.",
  endpoint: "دامنه یا IP عمومی سرور که کلاینت به آن وصل می‌شود.",
  address: "رنج IP داخلی تانل.",
  subnet: "رنج IP داخلی تانل.",
  persistent_keepalive: "هر چند ثانیه یک پاکت خالی برای زنده نگه داشتن اتصال.",
  preshared_keys: "برای هر دستگاه یک کلید اضافه جدا ساخته می‌شود.",
  private_key: "خالی بگذار تا کلید فعلی سرور بماند.",
  masquerade: "سایتی که به غریبه‌ها نشان داده می‌شود.",
  handshake_host: "سایت واقعی‌ای که هندشیک TLS از آن گرفته می‌شود.",
  keepalive_lo: "پروفایل گیمینگ 10 تا 20 ثانیه است.",
  decoy_origin: "غریبه‌ها به اینجا فرستاده می‌شوند؛ خالی یعنی صفحه پیش‌فرض.",
  vless_encryption: "خودِ جریان VLESS را رمز می‌کند تا اگر کانفیگ کاربر لو رفت، ترافیک ضبط‌شده خوانا نباشد؛ ضد فیلترینگ نیست. کلید خودکار ساخته و موقع ویرایش نگه داشته می‌شود.",
  xdrive_service: "ترافیک به شکل فایل در این ذخیره‌سازی رد و بدل می‌شود و کلاینت اصلاً به این سرور وصل نمی‌شود؛ کند و محدود به سهمیه سرویس است — راه آخر وقتی همه مسیرها بسته‌اند.",
  xdrive_remote_folder: "گوگل درایو: شناسه پوشه · S3: پیشوند کلید · local: پوشه مشترک (فقط تست).",
  xdrive_secret3: "هشدار: این رازها داخل کانفیگ هر کاربر می‌روند؛ برای XDRIVE حساب/باکت جدا بگذار.",
  awg_preset: "گیمینگ = پاکت اضافه کم، اولویت با پینگ؛ مخفی‌کاری = پنهان‌کاری قوی‌تر با حجم بیشتر؛ سفارشی = مقادیر دستی بخش پیشرفته. عوض کردن پروفایل مقادیر پیشرفته را بازنویسی می‌کند.",
  s3: "فقط AmneziaWG ۳٫۱؛ روی ۱٫۰ ذخیره می‌شود و اثری ندارد تا نسخه عوض شود.",
  s4: "فقط ۳٫۱؛ به همه پاکت‌های داده اضافه می‌شود (۰ تا ۳۲) و از MTU کم می‌کند.",
  i1: "پاکت‌های قبل از هندشیک با قالب CPS مثل <r 64>؛ خالی یعنی هیچ‌کدام. فقط ۳٫۱.",
  header_protection_key: "هدر پاکت‌ها را رمز می‌کند؛ خودکار برای هر اینباند ساخته و داخل کانفیگ ۳٫۱ کاربران می‌رود. خالی بگذار تا کلید قبلی بماند.",
  content_padding_addition: "پدینگ تصادفی اضافه روی هر پاکت داده، عدد یا بازه مثل 8-32؛ خالی یعنی خاموش. فقط ۳٫۱.",
  random_trailers: "دنباله تصادفی با اندازه متغیر به پاکت‌ها اضافه می‌کند. فقط ۳٫۱.",
  disable_cookies: "سرور دیگر پاسخ کوکی هندشیک نمی‌فرستد. فقط ۳٫۱.",
};

const TRANSPORT_LABELS: Record<string, string> = {
  tcp: "TCP", ws: "WebSocket", grpc: "gRPC", xhttp: "XHTTP",
  httpupgrade: "HTTPUpgrade", http: "HTTP/2", quic: "QUIC", udp: "UDP",
  mkcp: "mKCP", naive: "NaiveProxy", xdrive: "XDRIVE", masque: "MASQUE",
};

function uniqueTag(base: string, taken: string[]): string {
  if (!taken.includes(base)) return base;
  for (let n = 2; ; n += 1) {
    const candidate = `${base}-${n}`;
    if (!taken.includes(candidate)) return candidate;
  }
}

// the operator's shelf priority: Xray protocols first, then WireGuard/AmneziaWG,
// OpenVPN, Veilway — the rest follow in core-importance order, grouped
// and tidy. The shelf covers EVERY protocol of EVERY core (driven by
// the live wizard schemas, never a hardcoded list) and is searchable.
const PRESET_CORE_PRIORITY = ["xray", "wireguard", "openvpn", "veilway"];
const presetCoreRank = (coreId: string): number => {
  const p = PRESET_CORE_PRIORITY.indexOf(coreId);
  if (p >= 0) return p;
  const i = CORE_IMPORTANCE_ORDER.indexOf(coreId);
  return 100 + (i >= 0 ? i : 999);
};

function PresetShelf({ cores, schemas, onPick, onClose }: {
  cores: CoreView[];
  schemas: Map<string, WizardSchema | undefined>;
  onPick: (preset: PresetChoice) => void;
  onClose: () => void;
}) {
  const t = useT();
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const match = (...parts: (string | undefined)[]) =>
    !q || parts.some((x) => x?.toLowerCase().includes(q));

  const curated = [...PRESETS]
    .sort((a, b) => presetCoreRank(a.coreId) - presetCoreRank(b.coreId))
    .filter((preset) => match(
      t(`inbounds.preset.${preset.id}.name` as Key), preset.coreId, preset.protoId,
      PRESET_CORE_LABEL[preset.coreId]));

  const groups = [...cores]
    .sort((a, b) => presetCoreRank(a.id) - presetCoreRank(b.id)
      || (a.name || a.id).localeCompare(b.name || b.id))
    .map((core) => ({
      core,
      protocols: (schemas.get(core.id)?.protocols ?? []).filter((proto) =>
        match(proto.label, proto.id, core.id, core.name,
          protocolLabel(proto.id, core.id))),
    }))
    .filter((g) => g.protocols.length > 0);

  const genericPick = (core: CoreView, proto: WizardProtocol) => {
    const transport = proto.transports.find((x) => x.id === "tcp")
      ?? proto.transports[0];
    const fields: Record<string, string | string[]> = {};
    if (core.id === "wireguard") { fields.mtu = "1320"; fields.dns = "1.1.1.1"; }
    if (core.id === "veilway" && proto.id === "udp-obfs") {
      fields.mtu = "1320"; fields.dns = "1.1.1.1";
      fields.padding_profile = "gaming-minimal";
    }
    onPick({
      coreId: core.id, protoId: proto.id,
      transportId: transport?.id,
      securityId: transport?.securities[0]?.id,
      tag: proto.id === "ovpn" ? "openvpn" : proto.id,
      port: proto.default_port || 443,
      fields,
      nameKey: "inbounds.fromPreset" as Key,
      nameLabel: `${protocolLabel(proto.id, core.id)} · ${PRESET_CORE_LABEL[core.id] ?? core.name ?? core.id}`,
    });
  };

  return (
    <Dialog open onClose={onClose} wide
      title={<span className="inline-flex items-center gap-2"><Sparkles size={16} className="text-brand" />{t("inbounds.fromPreset")}</span>}
      subtitle={t("inbounds.presetSubtitle")}>
      <div className="sticky top-0 z-10 -mx-1 bg-surface-1 px-1 pb-3">
        <Input value={query} onChange={(e) => setQuery(e.target.value)}
          placeholder={t("inbounds.presetSearch")} aria-label={t("inbounds.presetSearch")}
          className="w-full" />
      </div>
      <div className="max-h-[62dvh] space-y-5 overflow-y-auto overscroll-contain pe-1 [touch-action:pan-y]">
        {curated.length > 0 && (
          <section>
            <h3 className="mb-2 text-[12px] font-bold uppercase tracking-wide text-content-3">
              {t("inbounds.presetRecommended")}
            </h3>
            <div className="grid gap-3 sm:grid-cols-2">
              {curated.map((preset) => {
                const core = cores.find((c) => c.id === preset.coreId);
                const schema = schemas.get(preset.coreId);
                const available = !!core &&
                  (!schema || schema.protocols.some((p) => p.id === preset.protoId));
                return (
                  <button key={preset.id} type="button" disabled={!available}
                    onClick={() => onPick({
                      ...preset.build(),
                      nameKey: `inbounds.preset.${preset.id}.name` as Key,
                    })}
                    className={`rounded-xl border border-border bg-surface-2 p-4 text-start transition-colors ${
                      available ? "hover:border-brand" : "cursor-not-allowed opacity-50"}`}>
                    <span className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold">
                        {t(`inbounds.preset.${preset.id}.name` as Key)}
                      </span>
                      <Badge tone="brand">
                        {PRESET_CORE_LABEL[preset.coreId] ?? core?.name ?? preset.coreId}
                      </Badge>
                    </span>
                    <span className="mt-1 block text-[12.5px] leading-relaxed text-content-2">
                      {t(`inbounds.preset.${preset.id}.use` as Key)}
                    </span>
                    <span className="mt-2 block text-[11.5px] text-content-3">
                      {available
                        ? t(`inbounds.preset.${preset.id}.meta` as Key)
                        : t("inbounds.presetUnavailable")}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>
        )}
        {groups.map(({ core, protocols }) => (
          <section key={core.id}>
            <h3 className="mb-2 flex items-center gap-2 text-[12px] font-bold uppercase tracking-wide text-content-3">
              {PRESET_CORE_LABEL[core.id] ?? core.name ?? core.id}
              <span className="font-medium normal-case tracking-normal">
                {protocols.length}
              </span>
            </h3>
            <div className="grid gap-2 sm:grid-cols-2">
              {protocols.map((proto) => {
                const unavailable = !!proto.availability
                  && proto.availability !== "supported";
                return (
                  <button key={proto.id} type="button" disabled={unavailable}
                    onClick={() => genericPick(core, proto)}
                    className={`rounded-xl border border-border bg-surface-2 px-3.5 py-3 text-start transition-colors ${
                      unavailable ? "cursor-not-allowed opacity-50" : "hover:border-brand"}`}>
                    <span className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-bold">
                        {protocolLabel(proto.id, core.id)}
                      </span>
                      <span className="text-[11.5px] tabular-nums text-content-3" dir="ltr">
                        {proto.default_port ? `:${proto.default_port}` : ""}
                      </span>
                    </span>
                    <span className="mt-0.5 block truncate text-[11.5px] text-content-3">
                      {unavailable
                        ? (proto.reason || t("inbounds.presetUnavailable"))
                        : proto.transports.map((x) => TRANSPORT_LABELS[x.id] ?? x.label).join(" · ")}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>
        ))}
        {curated.length === 0 && groups.length === 0 && (
          <p className="py-8 text-center text-sm text-content-3">
            {t("inbounds.presetNoResults")}
          </p>
        )}
      </div>
      <p className="mt-3 text-center text-xs text-content-3">{t("inbounds.presetNote")}</p>
    </Dialog>
  );
}

type FormMode = "create" | "edit" | "clone";
type FormTab = "form" | "json" | "targets";
type SectionId = "base" | "protocol" | "transport" | "tls" | "advanced";

const CERT_KEYS = new Set([
  "certificate", "certificate_key", "certificate_path", "certificate_key_path",
]);

function InboundFormDialog({ cores, schemas, schemasLoading, existingTags, mode: initialMode,
  initialCoreId, initial, preset, onClose, onDone, onDeleteRequest }: {
  cores: CoreView[];
  schemas: Map<string, WizardSchema | undefined>;
  schemasLoading: boolean;
  existingTags: Record<string, string[]>;
  mode: FormMode;
  initialCoreId: string;
  initial?: InboundRow;
  preset?: PresetChoice;
  onClose: () => void;
  onDone: (coreId: string, tag?: string) => void;
  onDeleteRequest: (coreId: string, tag: string) => void;
}) {
  const t = useT();
  const locale = useUI((s) => s.locale);
  const digits = useDigits();
  const [mode, setMode] = useState<FormMode>(initialMode);
  const [tab, setTab] = useState<FormTab>("form");
  const [coreId, setCoreId] = useState(preset?.coreId ?? initialCoreId);
  const [protoId, setProtoId] = useState(preset?.protoId ?? "");
  const [transportId, setTransportId] = useState(preset?.transportId ?? "");
  const [securityId, setSecurityId] = useState(preset?.securityId ?? "");
  const [tag, setTag] = useState(() => preset
    ? uniqueTag(preset.tag, existingTags[preset.coreId] ?? [])
    : "");
  const [listen, setListen] = useState("0.0.0.0");
  const [port, setPort] = useState<number | "">(preset?.port ?? "");
  const portTouchedRef = useRef(!!preset);
  const tagTouchedRef = useRef(!!preset);
  const [dialogSeed] = useState(() => Date.now());
  const [portNonce, setPortNonce] = useState(0);
  const [fields, setFields] = useState<Record<string, string | string[]>>(
    preset?.fields ?? {});
  const [touched, setTouched] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fatalError, setFatalError] = useState("");
  const [certMode, setCertMode] = useState<"ref" | "paste" | "path" | "auto">("auto");
  const [certRef, setCertRef] = useState("");
  const [targets, setTargets] = useState<Set<string>>(new Set(["master"]));
  const targetsTouchedRef = useRef(false);
  const [jsonText, setJsonText] = useState("");
  const [jsonError, setJsonError] = useState("");
  const [activeSection, setActiveSection] = useState<SectionId>("base");
  const [prefillNonce, setPrefillNonce] = useState(0);
  const sectionRefs = useRef<Partial<Record<SectionId, HTMLElement | null>>>({});

  const schema = schemas.get(coreId);
  const currentCore = cores.find((core) => core.id === coreId) ?? null;
  const scopedProtocols = schema?.protocols ?? [];
  const effProto = schema?.protocols.find((p) => p.id === protoId)
    ?? schema?.protocols[0] ?? null;
  const effTransport = effProto?.transports.find((x) => x.id === transportId)
    ?? effProto?.transports[0] ?? null;
  const effSecurity = effTransport?.securities.find((x) => x.id === securityId)
    ?? effTransport?.securities[0] ?? null;

  const certsQ = useQuery({
    queryKey: ["zagros", "certificates"],
    queryFn: () => api.get<{ certificates: { name: string; managed: boolean; expired: boolean }[] }>("/zagros/certificates"),
    staleTime: 60000,
  });
  const nodesQ = useQuery({
    queryKey: ["zagros", "nodes"],
    queryFn: () => api.get<NodeList>("/zagros/nodes"),
    staleTime: 60000, retry: false,
  });
  const nodes = nodesQ.data?.nodes ?? [];

  // host-aware random port suggestion, per core/protocol/dialog; the
  // «تصادفی» button bumps the nonce for a fresh draw. Edit mode never
  // touches the inbound's real port.
  const suggestPort = useQuery({
    queryKey: ["zagros", "suggest-port", coreId, effProto?.id ?? "auto", dialogSeed, portNonce],
    queryFn: () => api.get<{ port: number }>(`/zagros/cores/${coreId}/suggest-port`),
    enabled: mode !== "edit" && !!coreId && !!effProto && !effProto.fixed_port,
    staleTime: Infinity, gcTime: 0, retry: false,
  });
  useEffect(() => {
    if (mode === "edit" || portTouchedRef.current) return;
    if (suggestPort.data?.port) setPort(suggestPort.data.port);
    else if (suggestPort.isError)
      setPort(10000 + Math.floor(Math.random() * 50000));
  }, [suggestPort.data, suggestPort.isError, mode]);

  // a fresh create starts with the protocol's own name as the tag
  // (unique-ified); typing in the tag field ends the auto-naming
  useEffect(() => {
    if (mode !== "create" || preset || tagTouchedRef.current || !effProto) return;
    setTag(uniqueTag(effProto.id, existingTags[coreId] ?? []));
  }, [mode, preset, effProto, coreId, existingTags]);

  // Edit/Clone prefill: replay the existing document entry EXACTLY.
  // Representability, not authorship: seeded/legacy inbounds may lack
  // the wizard's transport/security keys — infer the missing cell
  // (exact, else the only transport, else tcp; security likewise).
  useEffect(() => {
    if (!initial || mode === "create" || !schema) return;
    const protoKey = String(initial.protocol ?? "").toLowerCase();
    const alias: Record<string, string> = { openvpn: "ovpn" };
    const p = schema.protocols.find(
      (x) => x.id.toLowerCase() === (alias[protoKey] ?? protoKey));
    const tr = p && (p.transports.find((x) => x.id === String(initial.transport ?? ""))
      ?? (p.transports.length === 1 ? p.transports[0] : undefined)
      ?? p.transports.find((x) => x.id === "tcp")
      ?? p.transports[0]);
    const sec = tr && (tr.securities.find((x) => x.id === String(initial.security ?? ""))
      ?? (tr.securities.length === 1 ? tr.securities[0] : undefined)
      ?? tr.securities.find((x) => x.id === "none")
      ?? tr.securities[0]);
    if (!p || !tr || !sec) {
      setFatalError(t("inbounds.notWizardRepresentable", { tag: String(initial.tag) }));
      return;
    }
    setFatalError("");
    setProtoId(p.id); setTransportId(tr.id); setSecurityId(sec.id);
    tagTouchedRef.current = true;
    setTag(mode === "clone"
      ? uniqueTag(`${initial.tag}-copy`, existingTags[coreId] ?? [])
      : String(initial.tag));
    if (typeof initial.listen === "string" && initial.listen) setListen(initial.listen);
    if (mode === "edit") {
      const portNum = p.fixed_port ? p.default_port : Number(initial.port);
      if (portNum > 0) { setPort(portNum); portTouchedRef.current = !p.fixed_port; }
    } else if (p.fixed_port) {
      setPort(p.default_port); portTouchedRef.current = false;
    } else {
      // clone gets a FRESH suggested port — two listeners, one socket
      setPort(""); portTouchedRef.current = false;
    }
    if (initial.certificate_path && initial.certificate_key_path) setCertMode("path");
    if (typeof initial.certificate_ref === "string" && initial.certificate_ref) {
      setCertMode("ref"); setCertRef(initial.certificate_ref);
    }
    const known = new Set(sec.fields.map((f) => f.key));
    const restored: Record<string, string | string[]> = {};
    const flat: Record<string, unknown> = { ...initial };
    for (const nest of ["settings", "streamSettings"] as const) {
      const sub = (initial as Record<string, unknown>)[nest];
      if (sub && typeof sub === "object" && !Array.isArray(sub)) {
        for (const [k, v] of Object.entries(sub as Record<string, unknown>)) {
          if (!(k in flat)) flat[k] = v;
        }
      }
    }
    for (const [k, v] of Object.entries(flat)) {
      if (!known.has(k) || v === undefined || v === null) continue;
      if (k === "certificate" || k === "certificate_key") continue;
      restored[k] = Array.isArray(v) ? (v as unknown[]).map(String) : String(v);
    }
    setFields(restored);
    setTouched(new Set());
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initial, schema, mode, prefillNonce]);

  // Edit targets: load the stored placement. No stored placement means
  // the inbound runs everywhere (master + every node) — say so with
  // every card checked. A failed load falls back to master only.
  const targetsQ = useQuery({
    queryKey: ["zagros", "studio", coreId, "inbound-targets"],
    queryFn: () => api.get<unknown>(`/zagros/studio/${coreId}/inbound-targets`),
    enabled: mode === "edit" && !!initial, retry: false,
  });
  const targetsAppliedRef = useRef<string>("");
  useEffect(() => {
    if (mode !== "edit" || !initial || targetsTouchedRef.current) return;
    const key = `${coreId}:${String(initial.tag)}`;
    if (targetsAppliedRef.current === key) return;
    if (targetsQ.isError) {
      targetsAppliedRef.current = key;
      setTargets(new Set(["master"]));
      return;
    }
    if (!targetsQ.data || nodesQ.isLoading) return;
    targetsAppliedRef.current = key;
    const stored = extractStoredTargets(targetsQ.data, String(initial.tag));
    setTargets(new Set(stored ?? ["master", ...nodes.map((n) => String(n.id))]));
  }, [mode, initial, coreId, targetsQ.data, targetsQ.isError, nodes, nodesQ.isLoading]);

  const resetForProtocol = (nextCoreId: string, proto: WizardProtocol | undefined) => {
    setProtoId(proto?.id ?? "");
    setTransportId(""); setSecurityId("");
    setFields({}); setTouched(new Set());
    setCertRef(""); setCertMode("auto");
    setJsonError("");
    if (proto?.fixed_port) {
      setPort(proto.default_port); portTouchedRef.current = false;
    } else if (!portTouchedRef.current) {
      setPort("");
    }
    if (proto && !tagTouchedRef.current)
      setTag(uniqueTag(proto.id, existingTags[nextCoreId] ?? []));
  };
  const pickCore = (nextCoreId: string) => {
    if (mode !== "create" || nextCoreId === coreId) return;
    const protocols = schemas.get(nextCoreId)?.protocols ?? [];
    const proto = protocols.find((candidate) =>
      !candidate.availability || candidate.availability === "supported")
      ?? protocols[0];
    tagTouchedRef.current = false;
    portTouchedRef.current = false;
    setCoreId(nextCoreId);
    resetForProtocol(nextCoreId, proto);
  };
  const pickProtocol = (proto: WizardProtocol) => {
    if (mode === "edit") return;
    if (proto.availability && proto.availability !== "supported") return;
    resetForProtocol(coreId, proto);
  };
  const pickTransport = (id: string) => {
    setTransportId(id); setSecurityId(""); setCertRef(""); setCertMode("auto");
  };
  const pickSecurity = (id: string) => {
    setSecurityId(id);
    setCertRef(""); setCertMode("auto");
    // stale certificate material must never survive a security switch
    setFields((current) => Object.fromEntries(
      Object.entries(current).filter(([key]) => !CERT_KEYS.has(key))));
  };

  const effectiveValue = (key: string): unknown => {
    if (fields[key] !== undefined) return fields[key];
    return effSecurity?.fields.find((f) => f.key === key)?.default;
  };
  const depsMet = (f: WizardField): boolean =>
    Object.entries(f.depends_on ?? {}).every(([key, allowed]) => {
      const v = effectiveValue(key);
      return allowed.includes(v === undefined || v === null ? "" : String(v));
    });

  const orderedTargets = useMemo(() => [
    ...(targets.has("master") ? ["master"] : []),
    ...[...targets].filter((x) => x !== "master")
      .sort((a, b) => Number(a) - Number(b)),
  ], [targets]);

  const spec = useMemo(() => {
    if (!effProto || !effTransport || !effSecurity) return null;
    const settings: Record<string, unknown> = {
      transport: effTransport.id,
      security: effSecurity.id,
    };
    for (const f of effSecurity.fields) {
      if (!depsMet(f)) continue;
      // the displayed schema default is part of the submitted spec
      const v = fields[f.key] === undefined ? f.default : fields[f.key];
      if (v === undefined || v === "") continue;
      if (CERT_KEYS.has(f.key)) {
        if (certMode === "paste" && (f.key === "certificate" || f.key === "certificate_key")) { /* keep */ }
        else if (certMode === "path" && f.key.endsWith("_path")) { /* keep */ }
        else continue;
      }
      settings[f.key] = f.type === "int"
        ? Number(v)
        : f.type === "bool"
          ? (typeof v === "boolean" ? v : v === "true")
          : v;
    }
    if (certMode === "ref" && certRef) settings.certificate_ref = certRef;
    return {
      tag: tag.trim(),
      protocol: effProto.id,
      listen: listen || null,
      port: Number(port),
      settings,
      targets: orderedTargets,
      ...(mode === "edit" && initial ? { editing_tag: String(initial.tag) } : {}),
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [effProto, effTransport, effSecurity, tag, listen, port, fields,
      certRef, certMode, mode, initial, orderedTargets]);

  const fieldErrors = useMemo(() => {
    const errs: Record<string, string> = {};
    for (const f of effSecurity?.fields ?? []) {
      if (!depsMet(f)) continue;
      const raw = fields[f.key];
      const empty = raw === undefined || raw === "" || (Array.isArray(raw) && raw.length === 0);
      const val = raw === undefined ? f.default : raw;
      if (f.required && (val === undefined || val === "" || (Array.isArray(val) && val.length === 0)))
        errs[f.key] = t("inbounds.form.required");
      else if (!empty && f.type === "int" && !/^-?\d+$/.test(String(raw)))
        errs[f.key] = t("inbounds.form.mustInt");
    }
    return errs;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [effSecurity, fields, t]);
  const missingRequired = (effSecurity?.fields ?? []).filter((f) => {
    if (!depsMet(f)) return false;
    const val = fields[f.key] === undefined ? f.default : fields[f.key];
    return f.required && (val === undefined || val === "" || (Array.isArray(val) && val.length === 0));
  });

  const tlsCertInvalid = effSecurity?.id === "tls" && (
    (certMode === "ref" && !certRef) ||
    (certMode === "path" && (!String(fields.certificate_path ?? "").trim() ||
                             !String(fields.certificate_key_path ?? "").trim())) ||
    (certMode === "paste" && (!String(fields.certificate ?? "").trim() !==
                              !String(fields.certificate_key ?? "").trim()))
  );

  const tagError = !tag.trim()
    ? t("inbounds.form.tagRequired")
    : mode !== "edit" && (existingTags[coreId] ?? []).includes(tag.trim())
      ? t("inbounds.form.tagClash")
      : "";
  const portError = !port || port < 1 || port > 65535
    ? t("inbounds.form.portRange") : "";

  const formValid = !!spec && !tagError && !portError &&
    missingRequired.length === 0 && Object.keys(fieldErrors).length === 0 &&
    !tlsCertInvalid && targets.size > 0 && !jsonError && !fatalError;

  // server-side dry-run of the EXACT create patch, as soon as the form
  // is valid — not gated on reaching a review step anymore
  const specKey = JSON.stringify(spec);
  const [debouncedSpecKey, setDebouncedSpecKey] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSpecKey(specKey), 400);
    return () => clearTimeout(timer);
  }, [specKey]);
  const preview = useQuery({
    queryKey: ["zagros", "wizard-preview", coreId, specKey, certMode, certRef],
    queryFn: () => api.post<WizardPreviewResult>(`/zagros/studio/${coreId}/wizard/preview`, spec),
    enabled: formValid && debouncedSpecKey === specKey,
    retry: false,
  });

  const inFlight = useRef(false);
  const submit = async () => {
    if (!spec || inFlight.current) return;
    inFlight.current = true;
    setBusy(true); setError("");
    try {
      const res = mode === "edit" && initial
        ? await api.put<{ materialized?: boolean | null; notice?: string; changed?: boolean }>(
            `/zagros/studio/${coreId}/wizard/inbound/${encodeURIComponent(String(initial.tag))}`, spec)
        : await api.post<{ materialized?: boolean | null; notice?: string; changed?: boolean }>(
            `/zagros/studio/${coreId}/wizard/inbound`, spec);
      toast.ok(
        mode === "edit"
          ? `inbound "${spec.tag}" updated on ${coreId}${res.materialized === false ? " (applies on next start)" : ""}`
          : res.changed === false
            ? `inbound "${spec.tag}" already exists as requested — nothing changed`
            : res.materialized === false
              ? `inbound "${spec.tag}" saved on ${coreId} (applies on next start)`
              : `inbound "${spec.tag}" created on ${coreId}`);
      onDone(coreId, spec.tag);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("common.error"));
      setBusy(false);
      inFlight.current = false;
    }
  };

  // ---- JSON tab: two-way sync with the flattened spec entry ----
  const jsonEntry = useMemo(() => {
    if (!spec) return null;
    const { transport, security, ...rest } = spec.settings;
    return {
      tag: spec.tag, listen: spec.listen, port: spec.port || null,
      protocol: spec.protocol, transport, security, ...rest,
      targets: spec.targets,
    };
  }, [spec]);
  const jsonEntryStr = jsonEntry ? JSON.stringify(jsonEntry, null, 2) : "";
  const jsonDirtyRef = useRef(false);
  useEffect(() => {
    // form -> JSON, unless the operator is editing the JSON text
    // itself (their draft — valid or broken — is never reformatted
    // under the cursor; broken JSON blocks saving until fixed)
    if (!jsonDirtyRef.current && !jsonError) setJsonText(jsonEntryStr);
  }, [jsonEntryStr, tab, jsonError]);

  const applyJson = (text: string) => {
    jsonDirtyRef.current = true;
    setJsonText(text);
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      setJsonError(t("inbounds.form.jsonInvalid"));
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setJsonError(t("inbounds.form.jsonInvalid"));
      return;
    }
    const entry = parsed as Record<string, unknown>;
    const nextTag = typeof entry.tag === "string" ? entry.tag : tag;
    const nextProtoId = typeof entry.protocol === "string" ? entry.protocol : effProto?.id ?? "";
    if (mode === "edit" && initial &&
        (nextTag !== String(initial.tag) ||
         nextProtoId.toLowerCase() !== String(initial.protocol ?? "").toLowerCase())) {
      setJsonError(t("inbounds.form.jsonLocked"));
      return;
    }
    // JSON stays inside the form's core context too — a protocol from
    // another core is not silently adopted into this form.
    const proto = scopedProtocols.find((candidate) => candidate.id === nextProtoId);
    if (!proto) {
      setJsonError(t("inbounds.form.protocolNone"));
      return;
    }
    const nextTransport = typeof entry.transport === "string"
      ? proto.transports.find((x) => x.id === entry.transport)
      : proto.transports[0];
    if (!nextTransport) { setJsonError(t("inbounds.form.jsonInvalid")); return; }
    const nextSecurity = typeof entry.security === "string"
      ? nextTransport.securities.find((x) => x.id === entry.security)
      : nextTransport.securities[0];
    if (!nextSecurity) { setJsonError(t("inbounds.form.jsonInvalid")); return; }
    let nextTargets: Set<string> | null = null;
    if (entry.targets !== undefined) {
      if (!Array.isArray(entry.targets) ||
          entry.targets.some((x) => typeof x !== "string" && typeof x !== "number")) {
        setJsonError(t("inbounds.form.jsonInvalid"));
        return;
      }
      nextTargets = new Set(entry.targets.map(String));
    }
    const reserved = new Set(["tag", "listen", "port", "protocol",
      "transport", "security", "targets", "editing_tag", "certificate_ref"]);
    const nextFields: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(entry)) {
      if (reserved.has(k) || v === undefined || v === null) continue;
      nextFields[k] = Array.isArray(v) ? v.map(String) : String(v);
    }
    setJsonError("");
    setProtoId(proto.id);
    setTransportId(nextTransport.id);
    setSecurityId(nextSecurity.id);
    tagTouchedRef.current = true;
    setTag(nextTag);
    if (typeof entry.listen === "string") setListen(entry.listen);
    if (typeof entry.port === "number" || typeof entry.port === "string") {
      portTouchedRef.current = true;
      setPort(entry.port === "" ? "" : Number(entry.port));
    }
    setFields(nextFields);
    if (typeof entry.certificate_ref === "string" && entry.certificate_ref) {
      setCertMode("ref"); setCertRef(entry.certificate_ref);
    } else if (nextFields.certificate_path) setCertMode("path");
    else if (nextFields.certificate) setCertMode("paste");
    else { setCertMode("auto"); setCertRef(""); }
    if (nextTargets) {
      targetsTouchedRef.current = true;
      setTargets(nextTargets);
    }
  };

  // ---- sections (only the relevant ones render) ----
  const visibleFields = (effSecurity?.fields ?? []).filter((f) => {
    if (!depsMet(f)) return false;
    if (CERT_KEYS.has(f.key)) {
      if (effSecurity?.id !== "tls") return false;
      if (certMode === "paste") return !f.key.endsWith("_path");
      if (certMode === "path") return f.key.endsWith("_path");
      return false;
    }
    return true;
  });
  const sectionOf = (f: WizardField): SectionId => {
    switch (f.section) {
      case "transport": case "headers": return "transport";
      case "tls": case "reality": case "certificate": return "tls";
      case "advanced": case "obfuscation": return "advanced";
      default: return "protocol"; // general / protocol / masquerade / unsectioned
    }
  };
  const fieldsIn = (id: SectionId) => visibleFields.filter((f) => sectionOf(f) === id);
  const showTransport = (effProto?.transports.length ?? 0) > 1 ||
    (effTransport?.securities.length ?? 0) > 1 || fieldsIn("transport").length > 0;
  const showTls = effSecurity?.id === "tls" || effSecurity?.id === "reality" ||
    fieldsIn("tls").length > 0;
  const sections: { id: SectionId; title: string }[] = [
    { id: "base", title: t("inbounds.form.secBase") },
    { id: "protocol", title: t("inbounds.form.secProtocol", { protocol: effProto?.label ?? "" }) },
    ...(showTransport ? [{ id: "transport" as SectionId, title: t("inbounds.form.secTransport") }] : []),
    ...(showTls
      ? [{ id: "tls" as SectionId, title: effSecurity?.id === "reality" ? "REALITY" : "TLS / REALITY" }]
      : []),
    { id: "advanced", title: t("inbounds.form.secAdvanced") },
  ];

  // jump-chip scrollspy against the dialog's scroll container
  useEffect(() => {
    if (tab !== "form") return;
    const first = sectionRefs.current.base;
    let scroller: HTMLElement | null = first?.parentElement ?? null;
    while (scroller && getComputedStyle(scroller).overflowY !== "auto" &&
           getComputedStyle(scroller).overflowY !== "scroll") {
      scroller = scroller.parentElement;
    }
    if (!scroller) return;
    const onScroll = () => {
      const top = scroller!.getBoundingClientRect().top + 130;
      let current: SectionId = "base";
      for (const s of sections) {
        const el = sectionRefs.current[s.id];
        if (el && el.getBoundingClientRect().top <= top) current = s.id;
      }
      setActiveSection(current);
    };
    scroller.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
    return () => scroller!.removeEventListener("scroll", onScroll);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, sections.map((s) => s.id).join(",")]);

  const fieldLabel = (f: WizardField) =>
    locale === "fa" ? FIELD_LABELS_FA[f.key] ?? f.label : f.label;
  const fieldHelp = (f: WizardField) =>
    locale === "fa" ? FIELD_HELP_FA[f.key] : f.help;

  const renderField = (f: WizardField) => {
    const err = fieldErrors[f.key];
    const showErr = !!err && (touched.has(f.key) || missingRequired.some((m) => m.key === f.key));
    const mark = () => setTouched((cur) => new Set(cur).add(f.key));
    const set = (v: string | string[]) => setFields((cur) => ({ ...cur, [f.key]: v }));
    if (f.type === "bool") {
      const on = String(fields[f.key] ?? f.default ?? "false") === "true";
      return (
        <div key={f.key}
          className="flex items-center justify-between gap-3 rounded-xl border border-border bg-surface-2 px-3.5 py-2.5 sm:col-span-2">
          <span className="min-w-0">
            <span className="block text-[13px]">{fieldLabel(f)}</span>
            {fieldHelp(f) && (
              <span className="block text-[11.5px] text-content-3">{fieldHelp(f)}</span>
            )}
          </span>
          <Switch checked={on} label={fieldLabel(f)}
            onChange={(v) => { set(String(v)); mark(); }} />
        </div>
      );
    }
    const wide = f.type === "textarea" || f.type === "file" || f.type === "multiselect";
    return (
      <div key={f.key} className={wide ? "sm:col-span-2" : undefined}>
        <Field label={fieldLabel(f)} required={f.required}
          error={showErr ? err : undefined}
          hint={showErr ? undefined : fieldHelp(f)}>
          {f.type === "select" ? (
            <Select value={(fields[f.key] as string) ?? String(f.default ?? f.options?.[0] ?? "")}
              onChange={(e) => { set(e.target.value); mark(); }}>
              {f.options?.map((o) => (
                <option key={o} value={o}>
                  {f.key === "awg_preset" && locale === "fa"
                    ? ({ gaming: "گیمینگ (پینگ کمتر)", stealth: "مخفی‌کاری (ضد شناسایی قوی‌تر)", custom: "سفارشی (دستی)" } as Record<string, string>)[o] ?? o
                    : o || "—"}
                </option>
              ))}
            </Select>
          ) : f.type === "textarea" || f.type === "file" ? (
            <>
              <Textarea rows={f.type === "file" ? 5 : 3}
                placeholder={f.placeholder}
                value={(fields[f.key] as string) ?? String(f.default ?? "")}
                onChange={(e) => set(e.target.value)}
                onBlur={mark} dir="ltr" className="font-mono text-[11px]" />
              {f.type === "file" && (
                <label className="mt-1.5 inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-brand hover:underline">
                  <input type="file" className="hidden" accept=".pem,.crt,.cer,.key,.txt"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const rd = new FileReader();
                      rd.onload = () => set(String(rd.result ?? ""));
                      rd.readAsText(file);
                      e.target.value = "";
                    }} />{t("or choose a file to paste its content")}</label>
              )}
            </>
          ) : f.type === "multiselect" ? (
            <div className="flex flex-wrap gap-2 pt-1.5">
              {f.options?.map((o) => {
                const cur = (fields[f.key] as string[]) ??
                  (Array.isArray(f.default) ? f.default : []);
                const on = cur.includes(o);
                return (
                  <button key={o} type="button"
                    onClick={() => { set(on ? cur.filter((x) => x !== o) : [...cur, o]); mark(); }}
                    className={`rounded-lg border px-2.5 py-1 text-[11.5px] ${on ? "border-brand bg-brand-soft text-brand" : "border-border text-content-2"}`}>
                    {o}
                  </button>
                );
              })}
            </div>
          ) : f.key === "ipsec_psk" ? (
            <div className="flex min-w-0 items-center gap-2" data-generated-secret="ipsec_psk">
              <Input type="text" autoComplete="off" placeholder={f.placeholder}
                value={(fields[f.key] as string) ?? String(f.default ?? "")}
                onChange={(e) => set(e.target.value)}
                onBlur={mark} dir="ltr" invalid={showErr} />
              <Button type="button" variant="secondary" size="icon"
                aria-label={t("copy IPsec pre-shared key")}
                title={t("copy IPsec pre-shared key")}
                onClick={async () => {
                  const value = String(fields[f.key] ?? f.default ?? "");
                  (await copyText(value)) ? toast.ok("pre-shared key copied") : toast.error(t("common.error"));
                }}>
                <Copy size={13} />
              </Button>
            </div>
          ) : (
            <Input type={f.type === "int" ? "number" : f.type === "password" ? "password" : "text"}
              placeholder={f.placeholder}
              value={(fields[f.key] as string) ?? String(f.default ?? "")}
              onChange={(e) => set(e.target.value)}
              onBlur={mark} dir="ltr" invalid={showErr} />
          )}
        </Field>
      </div>
    );
  };

  const targetName = (id: string) => id === "master"
    ? (locale === "fa" ? "مستر" : "Master")
    : nodes.find((n) => String(n.id) === id)?.name ?? id;
  const summary = effProto && port
    ? t("inbounds.form.summary", {
        protocol: effProto.label,
        port: formatNumber(Number(port), digits),
        targets: orderedTargets.map(targetName).join(locale === "fa" ? "، " : ", ") || "—",
      })
    : t("inbounds.form.fixErrors");

  const title = mode === "edit" ? t("inbounds.form.editTitle")
    : mode === "clone" ? t("inbounds.form.cloneTitle")
    : t("inbounds.form.addTitle");
  const subtitle = effProto
    ? `${currentCore?.name || coreId} · ${effProto.label}${preset && mode === "create"
        ? ` — ${t("inbounds.form.fromPreset", { name: preset.nameLabel ?? t(preset.nameKey) })}` : ""}`
    : undefined;

  const toggleTarget = (id: string) => {
    targetsTouchedRef.current = true;
    setTargets((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const sectionShell = (id: SectionId, index: number, children: React.ReactNode) => (
    <section key={id} id={`inbound-sec-${id}`}
      ref={(el) => { sectionRefs.current[id] = el; }}
      className="scroll-mt-32 pt-5">
      <h3 className="mb-3 flex items-center gap-2.5 text-[13px] font-bold">
        <span className="flex h-[19px] w-[19px] shrink-0 items-center justify-center rounded-full border border-border-strong text-[11px] text-brand">
          {formatNumber(index + 1, digits)}
        </span>
        {sections[index]?.title}
        <span className="h-px flex-1 bg-border" />
      </h3>
      {children}
    </section>
  );

  return (
    <Dialog open onClose={onClose} wide
      title={<span className="inline-flex items-center gap-2"><Sparkles size={16} className="text-brand" />{title}</span>}
      subtitle={subtitle}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-3">
          <span className={`text-xs ${formValid ? "text-content-3" : "text-danger"}`}>
            {formValid ? summary : t("inbounds.form.fixErrors")}
          </span>
          <span className="flex flex-wrap items-center gap-2">
            {mode === "edit" && initial && (
              <>
                <Button variant="danger" onClick={() => onDeleteRequest(coreId, String(initial.tag))}>
                  <Trash2 size={13} />{t("delete")}
                </Button>
                <Button variant="secondary" onClick={() => {
                  setMode("clone");
                  setPrefillNonce((n) => n + 1);
                  setTab("form");
                }}>
                  <Copy size={13} />{t("inbounds.form.clone")}
                </Button>
              </>
            )}
            <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
            <Button onClick={submit} loading={busy}
              disabled={!formValid || (!!preview.data && !preview.data.valid)}>
              {mode === "edit" ? t("inbounds.form.save") : t("inbounds.form.create")}
            </Button>
          </span>
        </div>
      }>
      {/* tabs — sticky under the dialog header */}
      <div className="sticky top-0 z-30 -mx-5 -mt-4 flex border-y border-border bg-surface-1 px-5">
        {([
          ["form", t("inbounds.form.tabForm")],
          ["json", "JSON"],
          ["targets", t("inbounds.form.tabTargets")],
        ] as [FormTab, string][]).map(([id, label]) => (
          <button key={id} type="button" onClick={() => {
              // leaving/entering the JSON tab re-syncs from the form,
              // unless a broken JSON draft is being preserved
              if (!jsonError) jsonDirtyRef.current = false;
              setTab(id);
            }}
            className={`-mb-px h-10 border-b-2 px-3.5 text-[13.5px] transition-colors ${
              tab === id
                ? "border-brand font-bold text-brand"
                : "border-transparent text-content-3 hover:text-content"}`}>
            {label}
          </button>
        ))}
      </div>

      {schemasLoading && scopedProtocols.length === 0 && (
        <div className="space-y-2 pt-4"><Skeleton className="h-10" /><Skeleton className="h-24" /></div>
      )}
      {!schemasLoading && !effProto && (
        <p role="alert" className="mt-4 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">
          {fatalError || t("common.error")}
        </p>
      )}

      {tab === "form" && effProto && effTransport && effSecurity && (
        <>
          {/* jump chips */}
          <div className="sticky top-10 z-20 -mx-5 flex gap-1.5 overflow-x-auto border-b border-border bg-surface-1 px-5 py-2.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
            {sections.map((s) => (
              <button key={s.id} type="button"
                onClick={() => sectionRefs.current[s.id]?.scrollIntoView({ behavior: "smooth", block: "start" })}
                className={`shrink-0 rounded-full border px-3.5 py-1 text-xs transition-colors ${
                  activeSection === s.id
                    ? "border-brand bg-brand-soft font-bold text-brand"
                    : "border-border bg-surface-2 text-content-3 hover:text-content"}`}>
                {s.title}
              </button>
            ))}
          </div>

          {effProto.security_class === "legacy_insecure" && (
            <div className="mt-4 rounded-xl border border-danger/40 bg-danger-soft p-3 text-xs text-danger">
              <p className="font-semibold">{t("Legacy / Insecure")}</p>
              <p className="mt-1">{t("PPTP has known cryptographic weaknesses. Both risk acceptance and Internet-exposure confirmation are required and validated again by the backend.")}</p>
            </div>
          )}

          {fatalError && (
            <p role="alert" className="mt-4 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">
              {fatalError}
            </p>
          )}

          {sections.map((s, index) => {
            if (s.id === "base") return sectionShell(s.id, index, (
              <div className="grid gap-3.5 sm:grid-cols-2">
                <Field label={t("inbounds.form.core")}
                  hint={mode === "create"
                    ? t("inbounds.form.coreHelp")
                    : t("inbounds.form.coreLocked")}>
                  <Select value={coreId} disabled={mode !== "create"}
                    onChange={(e) => pickCore(e.target.value)}>
                    {cores.map((core) => (
                      <option key={core.id} value={core.id}>{core.name || core.id}</option>
                    ))}
                  </Select>
                </Field>
                <Field label={t("inbounds.form.protocol")}
                  hint={mode === "edit"
                    ? t("inbounds.form.protocolLocked")
                    : t("inbounds.form.protocolHelp")}>
                  <ProtocolDropdown
                    protocols={scopedProtocols}
                    protoId={effProto.id}
                    disabled={mode === "edit"}
                    onPick={pickProtocol} />
                </Field>
                <Field label={t("inbounds.form.tag")} required
                  error={tagError || undefined}
                  hint={mode === "edit" ? t("inbounds.form.tagLocked") : t("inbounds.form.tagHelp")}>
                  <Input value={tag} dir="ltr" disabled={mode === "edit"}
                    invalid={!!tagError}
                    onChange={(e) => { tagTouchedRef.current = true; setTag(e.target.value); }} />
                </Field>
                <Field label={t("inbounds.form.port")} required
                  error={portError || undefined}
                  hint={effProto.fixed_port
                    ? t("inbounds.form.portFixed")
                    : mode !== "edit" && !portTouchedRef.current
                      ? t("inbounds.form.portSuggested")
                      : undefined}>
                  <span className="flex gap-2">
                    <Input type="number" min={1} max={65535} dir="ltr"
                      value={port === "" ? "" : port}
                      disabled={!!effProto.fixed_port}
                      invalid={!!portError}
                      placeholder={suggestPort.isFetching ? "…" : undefined}
                      onChange={(e) => {
                        if (effProto.fixed_port) return;
                        portTouchedRef.current = true;
                        setPort(e.target.value === "" ? "" : Number(e.target.value));
                      }} />
                    {!effProto.fixed_port && mode !== "edit" && (
                      <Button type="button" variant="secondary" className="shrink-0"
                        loading={suggestPort.isFetching}
                        onClick={() => {
                          portTouchedRef.current = false;
                          setPortNonce((n) => n + 1);
                        }}>
                        {t("inbounds.form.randomPort")}
                      </Button>
                    )}
                  </span>
                </Field>
              </div>
            ));
            if (s.id === "protocol") return sectionShell(s.id, index,
              fieldsIn("protocol").length ? (
                <div className="grid gap-3.5 sm:grid-cols-2">
                  {fieldsIn("protocol").map(renderField)}
                </div>
              ) : (
                <p className="text-[12.5px] text-content-3">{t("inbounds.form.noProtocolFields")}</p>
              ));
            if (s.id === "transport") return sectionShell(s.id, index, (
              <div className="grid gap-3.5 sm:grid-cols-2">
                {effProto.transports.length > 1 && (
                  <Field label={t("inbounds.form.network")}>
                    <Select value={effTransport.id}
                      onChange={(e) => pickTransport(e.target.value)}>
                      {effProto.transports.map((tr) => (
                        <option key={tr.id} value={tr.id}>
                          {TRANSPORT_LABELS[tr.id] ?? tr.label}
                        </option>
                      ))}
                    </Select>
                  </Field>
                )}
                {effTransport.securities.length > 1 && (
                  <Field label={t("inbounds.form.security")}>
                    <Select value={effSecurity.id}
                      onChange={(e) => pickSecurity(e.target.value)}>
                      {effTransport.securities.map((sec) => (
                        <option key={sec.id} value={sec.id}>
                          {sec.id === "none"
                            ? (locale === "fa" ? "بدون امنیت" : "None")
                            : sec.id === "reality"
                              ? (locale === "fa" ? "REALITY — بدون دامنه" : "REALITY")
                              : sec.id === "tls"
                                ? (locale === "fa" ? "TLS — با دامنه و گواهی" : "TLS")
                                : sec.label}
                        </option>
                      ))}
                    </Select>
                  </Field>
                )}
                {fieldsIn("transport").map(renderField)}
              </div>
            ));
            if (s.id === "tls") return sectionShell(s.id, index, (
              <div className="grid gap-3.5 sm:grid-cols-2">
                {effSecurity.id === "tls" && (
                  <Field label={t("certificate source")} required
                    hint={t("exactly ONE source is applied — stored pairs and paths are validated (PEM + match + expiry) server-side")}>
                    <Select value={certMode}
                      onChange={(e) => setCertMode(e.target.value as "ref" | "paste" | "path" | "auto")}>
                      <option value="auto">{t("auto-generate (self-signed, runtime-only — not added to Certificates)")}</option>
                      <option value="ref">{t("stored certificate (from the Certificates registry)")}</option>
                      <option value="paste">{t("paste PEM content")}</option>
                      <option value="path">{t("file paths on this server")}</option>
                    </Select>
                  </Field>
                )}
                {effSecurity.id === "tls" && certMode === "ref" && (
                  <Field label={t("stored certificate")} required
                    hint={!certRef ? t("inbounds.form.certPickHint") : undefined}>
                    <Select value={certRef} onChange={(e) => setCertRef(e.target.value)}>
                      <option value="">{t("inbounds.form.chooseCert")}</option>
                      {(certsQ.data?.certificates ?? []).filter((c) => c.managed).map((c) => (
                        <option key={c.name} value={c.name}>{c.name}{c.expired ? " (EXPIRED)" : ""}</option>
                      ))}
                    </Select>
                  </Field>
                )}
                {effSecurity.id === "tls" && certMode === "ref" && certRef && (
                  <p className="rounded-lg border border-brand/30 bg-brand-soft/30 px-2.5 py-1.5 text-[11px] text-brand sm:col-span-2">
                    {t("inbounds.form.certUsing", { name: certRef })}
                  </p>
                )}
                {fieldsIn("tls").map(renderField)}
              </div>
            ));
            return sectionShell(s.id, index, (
              <div className="grid gap-3.5 sm:grid-cols-2">
                <Field label={t("inbounds.form.listen")} hint={t("inbounds.form.listenHelp")}>
                  <Select value={listen} onChange={(e) => setListen(e.target.value)}>
                    <option value="0.0.0.0">0.0.0.0</option>
                    <option value="127.0.0.1">127.0.0.1</option>
                    {listen !== "0.0.0.0" && listen !== "127.0.0.1" && (
                      <option value={listen}>{listen}</option>
                    )}
                  </Select>
                </Field>
                {fieldsIn("advanced").map(renderField)}
              </div>
            ));
          })}

          {/* server-side preview verdict on the exact patch */}
          <div className="pt-5">
            {!formValid ? (
              <p className="flex items-center gap-1.5 rounded-xl border border-border px-3 py-2 text-[11.5px] text-content-3">
                <XCircle size={13} />{t("inbounds.form.previewWaiting")}
              </p>
            ) : preview.isPending ? (
              <p className="flex items-center gap-1.5 rounded-xl border border-border px-3 py-2 text-[11.5px] text-content-3">
                <Loader2 size={13} className="animate-spin" />{t("server-side preview of the exact patch…")}
              </p>
            ) : preview.isError ? (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-[11.5px] text-danger">
                <span>{preview.error instanceof ApiError ? preview.error.message : t("inbounds.form.previewFailed")}</span>
                <Button variant="ghost" size="sm" onClick={() => preview.refetch()}>
                  {t("inbounds.form.retry")}
                </Button>
              </div>
            ) : preview.data?.valid ? (
              <div className="rounded-xl border border-ok/30 bg-ok-soft px-3 py-2 text-[11.5px]">
                <p className="flex items-center gap-1.5 font-medium text-ok">
                  <CheckCircle2 size={13} />{t("server validation passed — this exact patch will be applied:")}
                </p>
                {preview.data.diff && (
                  <details className="mt-1.5">
                    <summary className="cursor-pointer text-content-3 hover:text-content-2">
                      {t("inbounds.form.viewDiff")}
                    </summary>
                    <pre className="mt-1 max-h-44 overflow-auto rounded-lg bg-surface-1 p-2 font-mono text-[11px] text-content-2" dir="ltr">{preview.data.diff}</pre>
                  </details>
                )}
              </div>
            ) : preview.data ? (
              <div className="rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-[11.5px] text-danger">
                <p className="flex items-center gap-1.5 font-medium">
                  <XCircle size={13} />{t("server validation rejected this inbound:")}
                </p>
                <ul className="mt-1 list-inside list-disc font-mono text-[11px]" dir="ltr">
                  {preview.data.errors.map((e) => <li key={e}>{e}</li>)}
                </ul>
              </div>
            ) : null}
          </div>
        </>
      )}

      {tab === "json" && (
        <div className="pt-4">
          <p className="mb-2.5 text-xs text-content-3">{t("inbounds.form.jsonNote")}</p>
          <Textarea rows={18} dir="ltr" spellCheck={false}
            value={jsonText}
            onChange={(e) => applyJson(e.target.value)}
            className={`font-mono text-xs leading-relaxed ${jsonError ? "border-danger" : ""}`} />
          {jsonError && (
            <p role="alert" className="mt-2 text-xs text-danger">{jsonError}</p>
          )}
        </div>
      )}

      {tab === "targets" && (
        <div className="space-y-2.5 pt-4">
          <p className="text-[13px] text-content-2">{t("inbounds.form.targetsLead")}</p>
          <TargetCard
            on={targets.has("master")}
            name={t("inbounds.form.targetMaster")}
            desc={t("inbounds.form.targetMasterDesc")}
            badge={t("inbounds.form.targetDefault")} badgeTone="brand"
            onToggle={() => toggleTarget("master")} />
          {nodes.map((node) => (
            <TargetCard key={node.id}
              on={targets.has(String(node.id))}
              name={node.name}
              desc={[node.address, node.status].filter(Boolean).join(" · ")}
              badge={t("inbounds.form.targetNode")} badgeTone="muted"
              onToggle={() => toggleTarget(String(node.id))} />
          ))}
          {targets.size === 0 && (
            <p role="alert" className="text-[12.5px] text-danger">
              {t("inbounds.form.targetsRequired")}
            </p>
          )}
        </div>
      )}

      {error && effProto && (
        <p role="alert" className="mt-3 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger">
          {error}
        </p>
      )}
    </Dialog>
  );
}

function TargetCard({ on, name, desc, badge, badgeTone, onToggle }: {
  on: boolean; name: string; desc: string;
  badge: string; badgeTone: "brand" | "muted"; onToggle: () => void;
}) {
  return (
    <button type="button" aria-pressed={on} onClick={onToggle}
      className={`flex w-full items-center gap-3 rounded-xl border p-3.5 text-start transition-colors ${
        on ? "border-brand bg-brand-soft/40" : "border-border bg-surface-2 hover:border-border-strong"}`}>
      <span className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-md border text-[13px] font-black ${
        on ? "border-brand bg-brand text-white" : "border-border-strong text-transparent"}`}>
        <Check size={13} strokeWidth={3.5} />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block text-[13.5px] font-bold">{name}</span>
        {desc && <span className="block truncate text-xs text-content-3" dir="auto">{desc}</span>}
      </span>
      <Badge tone={badgeTone}>{badge}</Badge>
    </button>
  );
}

// Searchable protocol list scoped to the form's current core only.
// The core selector above owns core switching; this dropdown never
// becomes a cross-core shopping list.
function ProtocolDropdown({ protocols, protoId, disabled, onPick }: {
  protocols: WizardProtocol[]; protoId: string;
  disabled?: boolean; onPick: (proto: WizardProtocol) => void;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const rootRef = useRef<HTMLDivElement | null>(null);
  const current = protocols.find((proto) => proto.id === protoId);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [open]);
  const needle = query.trim().toLowerCase();
  const items = protocols.filter((proto) => !needle ||
    proto.label.toLowerCase().includes(needle) ||
    proto.id.toLowerCase().includes(needle));
  return (
    <div ref={rootRef} className="relative">
      <button type="button" disabled={disabled}
        onClick={() => { setOpen((v) => !v); setQuery(""); }}
        className="flex h-9 w-full items-center justify-between gap-2 rounded-xl border border-border bg-surface-1 px-3 text-sm transition-colors hover:border-border-strong disabled:cursor-not-allowed disabled:opacity-60">
        <span className="truncate font-medium">{current?.label ?? protoId}</span>
        <ChevronDown size={14} className="shrink-0 text-content-3" />
      </button>
      {open && !disabled && (
        <div className="absolute inset-x-0 top-full z-40 mt-1 overflow-hidden rounded-xl border border-border-strong bg-surface-2 shadow-pop">
          <div className="border-b border-border p-2">
            <Input autoFocus value={query} placeholder={t("inbounds.form.protocolSearch")}
              onChange={(e) => setQuery(e.target.value)} />
          </div>
          <div className="max-h-64 overflow-y-auto p-1.5">
            {items.length === 0 ? (
              <p className="p-3.5 text-center text-[12.5px] text-content-3">
                {t("inbounds.form.protocolNone")}
              </p>
            ) : items.map((proto) => {
              const unavailable = !!proto.availability && proto.availability !== "supported";
              const active = proto.id === protoId;
              return (
                <button key={proto.id} type="button"
                  disabled={unavailable}
                  title={proto.reason ?? undefined}
                  onClick={() => { setOpen(false); onPick(proto); }}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-start text-[13px] transition-colors ${
                    unavailable ? "cursor-not-allowed opacity-50"
                    : active ? "bg-brand-soft font-semibold text-brand"
                    : "text-content-2 hover:bg-surface-1 hover:text-content"}`}>
                  <span className="min-w-0">
                    <span className="block truncate">{proto.label}</span>
                    {unavailable && (
                      <span className="block text-[11px] text-warn">
                        {proto.availability?.replace(/_/g, " ")}
                        {proto.reason ? ` — ${proto.reason}` : ""}
                      </span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

// The inbound-targets endpoint is being built in parallel; accept the
// plausible shapes ({targets:{tag:[...]}}, {inbounds:{...}}, a bare
// map, an entry list, or a bare target list) and treat "no entry" as
// unplaced (= runs everywhere), never as an error.
function extractStoredTargets(data: unknown, tag: string): string[] | null {
  const asList = (v: unknown): string[] | null =>
    Array.isArray(v) && v.every((x) => typeof x === "string" || typeof x === "number")
      ? v.map(String) : null;
  if (Array.isArray(data)) {
    const direct = asList(data);
    if (direct) return direct;
    for (const entry of data) {
      if (entry && typeof entry === "object") {
        const e = entry as Record<string, unknown>;
        if (e.tag === tag) return asList(e.targets);
      }
    }
    return null;
  }
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    for (const key of ["targets", "inbounds", "placements"]) {
      const sub = obj[key];
      if (sub && typeof sub === "object" && !Array.isArray(sub)) {
        const hit = asList((sub as Record<string, unknown>)[tag]);
        if (hit) return hit;
      }
      const direct = asList(sub);
      if (direct && key === "targets") return direct;
    }
    return asList(obj[tag]);
  }
  return null;
}
