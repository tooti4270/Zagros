// Host Settings — Marzban-parity, panel-native.
//
// One page, one API surface for EVERY core: GET/PUT /zagros/cores/{id}/hosts.
// The server keeps the honest split (xray → legacy hosts table, byte-parity;
// every other core → the platform Host Settings engine), so this page never
// special-cases. Full Marzban field set per entry; an entry's ROW ORDER is
// its priority (first = highest) — reorder with the arrows; no drag lib for
// a 2-button action.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown, ChevronUp, Plus, RefreshCcw, Save, ServerCog, Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "../components/feedback";
import { Badge, Button, Card, EmptyState, ErrorState, Field, Input, Select, Switch, cn } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useT } from "../lib/i18n";
import type { InboundCatalogGroup } from "../lib/types";

// the full wire shape the API serves (both backends)
interface HostRow {
  remark: string;
  address: string;
  port: number | null;
  sni: string;
  host: string;
  path: string;
  security: string;
  alpn: string;
  fingerprint: string;
  allowinsecure: boolean;
  is_disabled: boolean;
  mux_enable: boolean;
  fragment_setting: string;
  noise_setting: string;
  random_user_agent: boolean;
  use_sni_as_host: boolean;
  address_selection_mode: string;
  address_selection_ttl: number | null;
  sni_selection_mode: string;
  sni_selection_ttl: number | null;
  host_selection_mode: string;
  host_selection_ttl: number | null;
  [key: string]: unknown; // unknown extras preserved verbatim on save
}

type HostMap = Record<string, HostRow[]>;

const ALPN_OPTIONS = ["", "h3", "h2", "http/1.1", "h3,h2", "h2,http/1.1", "h3,h2,http/1.1"];
const FP_OPTIONS = ["", "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"];
const SECURITY_OPTIONS = ["inbound_default", "none", "tls"];

const blank = (): HostRow => ({
  remark: "", address: "", port: null, sni: "", host: "", path: "",
  security: "inbound_default", alpn: "", fingerprint: "",
  allowinsecure: false, is_disabled: false,
  mux_enable: false, fragment_setting: "", noise_setting: "",
  random_user_agent: false, use_sni_as_host: false,
  address_selection_mode: "random", address_selection_ttl: null,
  sni_selection_mode: "random", sni_selection_ttl: null,
  host_selection_mode: "random", host_selection_ttl: null,
});

const normalize = (raw: Record<string, unknown>): HostRow => ({
  ...blank(), ...raw,
  remark: String(raw.remark ?? ""),
  address: String(raw.address ?? ""),
  port: (raw.port as number | null) ?? null,
  sni: String(raw.sni ?? ""), host: String(raw.host ?? ""), path: String(raw.path ?? ""),
  security: String(raw.security ?? "inbound_default") || "inbound_default",
  alpn: String(raw.alpn ?? ""), fingerprint: String(raw.fingerprint ?? ""),
  allowinsecure: Boolean(raw.allowinsecure), is_disabled: Boolean(raw.is_disabled),
  mux_enable: Boolean(raw.mux_enable),
  fragment_setting: String(raw.fragment_setting ?? ""),
  noise_setting: String(raw.noise_setting ?? ""),
  random_user_agent: Boolean(raw.random_user_agent),
  use_sni_as_host: Boolean(raw.use_sni_as_host),
  address_selection_mode: String(raw.address_selection_mode ?? "random"),
  address_selection_ttl: (raw.address_selection_ttl as number | null) ?? null,
  sni_selection_mode: String(raw.sni_selection_mode ?? "random"),
  sni_selection_ttl: (raw.sni_selection_ttl as number | null) ?? null,
  host_selection_mode: String(raw.host_selection_mode ?? "random"),
  host_selection_ttl: (raw.host_selection_ttl as number | null) ?? null,
});

/**
 * Canonical API shape.  The legacy Xray ProxyHost model uses non-null enums
 * for security/ALPN/fingerprint; sending null made an ordinary non-TLS host
 * fail Pydantic validation before it reached the database.  Optional address
 * decorations still use null, but enum-backed fields always carry their
 * explicit empty/default values.
 */
const denormalize = (row: HostRow): Record<string, unknown> => ({
  ...row,
  port: row.port ?? null,
  sni: row.sni || null, host: row.host || null, path: row.path || null,
  security: row.security || "inbound_default",
  alpn: row.alpn || "", fingerprint: row.fingerprint || "",
  fragment_setting: row.fragment_setting || null,
  noise_setting: row.noise_setting || null,
});

// item 16: protocol-aware editor — rendered from the server's own field
// matrix (GET …/hosts/schema); xray keeps the full legacy Marzban set.
const XRAY_ALL_FIELDS = [
  "remark", "address", "port", "is_disabled", "host", "path", "sni",
  "allowinsecure", "use_sni_as_host", "security", "alpn", "fingerprint",
  "fragment_setting", "noise_setting", "mux_enable", "random_user_agent",
];

// --------------------------------------------------------------------- //
// Block C (C-3): the Rebecca Hosts layer — rhost identity + service
// membership, listed BELOW the per-core presentation editor (the operator).
// Presentation rows keep their existing writers; this layer never
// edits them, it only wraps (bind), enables/disables and unwraps.
// --------------------------------------------------------------------- //

interface RHostView {
  id: number;
  core_id: string;
  remark: string;
  inbound_tag: string;
  address: string;
  port: number | null;
  is_disabled: boolean;
  dangling: boolean;
  memberships: { service_id: number; service_name: string; sort: number }[];
}

interface RHostCandidate {
  core_id: string;
  core_host_id?: number;
  legacy_host_id?: number;
  inbound_tag: string;
  remark: string;
  address: string;
  port: number | null;
}

function ServiceHostsLayer() {
  const t = useT();
  const qc = useQueryClient();
  const [candidate, setCandidate] = useState<string>("");
  const [busy, setBusy] = useState(false);

  const layerQ = useQuery({
    queryKey: ["zagros", "hosts-layer"],
    queryFn: () => api.get<{ rhosts: RHostView[]; candidates: RHostCandidate[] }>(
      "/zagros/hosts/rhosts"),
  });
  const rhosts = layerQ.data?.rhosts ?? [];
  const candidates = layerQ.data?.candidates ?? [];

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["zagros", "hosts-layer"] });
    qc.invalidateQueries({ queryKey: ["zagros", "services"] });
  };

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await fn();
      invalidate();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };

  const bind = () => {
    const found = candidates[Number(candidate)];
    if (!found) return;
    void run(async () => {
      await api.post("/zagros/hosts/rhosts/bind", {
        core_id: found.core_id,
        core_host_id: found.core_host_id ?? null,
        legacy_host_id: found.legacy_host_id ?? null,
      });
      setCandidate("");
      toast.ok(t("common.saved"));
    });
  };

  return (
    <Card className="space-y-3 p-4">
      <div>
        <h2 className="text-sm font-bold tracking-tight">{t("hosts.layerTitle")}</h2>
        <p className="mt-0.5 text-[12px] leading-5 text-content-3">{t("hosts.layerHint")}</p>
      </div>
      {rhosts.length === 0 ? (
        <p className="text-[13px] text-content-3">{t("hosts.layerEmpty")}</p>
      ) : (
        <div className="max-w-full overflow-x-auto [touch-action:pan-x_pan-y]">
          <table className="w-full min-w-[640px] text-sm">
            <thead>
              <tr className="border-b border-border text-start text-[11px] uppercase tracking-wide text-content-3">
                <th className="px-2 py-2 font-semibold">{t("hosts.remark")}</th>
                <th className="px-2 py-2 font-semibold">{t("hosts.address")}</th>
                <th className="px-2 py-2 font-semibold">{t("hosts.layerServices")}</th>
                <th className="px-2 py-2 font-semibold">{t("status")}</th>
                <th className="px-2 py-2" />
              </tr>
            </thead>
            <tbody>
              {rhosts.map((host) => (
                <tr key={host.id} className="border-b border-border/60">
                  <td className="px-2 py-2">
                    <span className="font-medium">{host.remark || "—"}</span>
                    <span className="block text-[11px] text-content-3">
                      {host.core_id} · {host.inbound_tag}
                    </span>
                  </td>
                  <td className="px-2 py-2 tabular-nums" dir="ltr">
                    {host.address}{host.port ? `:${host.port}` : ""}
                  </td>
                  <td className="px-2 py-2">
                    <span className="flex flex-wrap gap-1">
                      {host.memberships.map((m) => (
                        <Badge key={m.service_id} tone="brand">{m.service_name}</Badge>
                      ))}
                      {host.memberships.length === 0 && <span className="text-content-3">—</span>}
                    </span>
                  </td>
                  <td className="px-2 py-2">
                    {host.dangling
                      ? <Badge tone="danger">{t("hosts.layerDangling")}</Badge>
                      : host.is_disabled
                        ? <Badge tone="muted">{t("hosts.disabled")}</Badge>
                        : <Badge tone="ok">{t("status.active")}</Badge>}
                  </td>
                  <td className="px-2 py-2">
                    <span className="flex items-center justify-end gap-1">
                      <Switch checked={!host.is_disabled} disabled={busy}
                        onChange={(next) => void run(() =>
                          api.post(`/zagros/hosts/rhosts/${host.id}/disabled`,
                            { disabled: !next }))} />
                      <Button variant="ghost" size="icon" disabled={busy}
                        aria-label={t("delete")}
                        onClick={() => void run(async () => {
                          await api.delete(`/zagros/hosts/rhosts/${host.id}`);
                          toast.ok(t("common.saved"));
                        })}>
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
      {candidates.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
          <Select value={candidate} onChange={(e) => setCandidate(e.target.value)}
            className="min-w-64 flex-1">
            <option value="">{t("hosts.layerBindSelect")}</option>
            {candidates.map((c, i) => (
              <option key={i} value={i}>
                {c.core_id} · {c.inbound_tag} — {c.remark || c.address}
              </option>
            ))}
          </Select>
          <Button size="sm" disabled={busy || candidate === ""} onClick={bind}>
            <Plus size={14} /> {t("hosts.layerBind")}
          </Button>
        </div>
      )}
    </Card>
  );
}

export default function Hosts() {
  const t = useT();
  const qc = useQueryClient();
  const [coreId, setCoreId] = useState<string>("");
  const [dirty, setDirty] = useState<Record<string, boolean>>({});
  const [saving, setSaving] = useState<string | null>(null); // tag | "all" | null
  const [edited, setEdited] = useState<HostMap | null>(null);

  const catalogQ = useQuery({
    queryKey: ["zagros", "inbounds-catalog"],
    queryFn: () => api.get<{ groups: InboundCatalogGroup[] }>("/zagros/inbounds"),
    staleTime: 60000,
  });
  const groups = useMemo(
    () => (catalogQ.data?.groups ?? []).filter((g) => (g.inbounds ?? []).length > 0),
    [catalogQ.data]);
  const effectiveCore = coreId || groups[0]?.core_id || "";

  const hostsQ = useQuery({
    queryKey: ["zagros", "hosts", effectiveCore],
    enabled: !!effectiveCore,
    queryFn: () => api.get<HostMap>(`/zagros/cores/${effectiveCore}/hosts`),
  });
  // edit buffer = server state until the admin starts typing
  const live: HostMap = useMemo(() => {
    const map: HostMap = {};
    for (const [tag, rows] of Object.entries(hostsQ.data ?? {}))
      map[tag] = (rows as Record<string, unknown>[]).map(normalize);
    return map;
  }, [hostsQ.data]);
  const hosts: HostMap = edited ?? live;

  const schemaQ = useQuery({
    queryKey: ["zagros", "hosts-schema", effectiveCore],
    enabled: !!effectiveCore && effectiveCore !== "xray",
    queryFn: () => api.get<{ engine: string | null; inbounds: { tag: string; protocol: string; fields: string[] }[] }>(`/zagros/cores/${effectiveCore}/hosts/schema`),
    staleTime: 60000,
  });
  const allowedFieldsFor = (tag: string): Set<string> => {
    if (effectiveCore === "xray") return new Set(XRAY_ALL_FIELDS);
    const found = schemaQ.data?.inbounds.find((i) => i.tag === tag);
    return new Set(found?.fields ?? ["remark", "address", "port", "is_disabled"]);
  };

  const group = groups.find((g) => g.core_id === effectiveCore);
  const tags = useMemo(() => {
    const fromCatalog = group ? group.inbounds.map((i) => i.tag) : [];
    for (const tag of Object.keys(hosts)) if (!fromCatalog.includes(tag)) fromCatalog.push(tag);
    return fromCatalog;
  }, [group, hosts]);
  const isXray = effectiveCore === "xray";

  const setHosts = (next: HostMap, tag?: string) => {
    setEdited(next);
    setDirty((d) => ({ ...d, [tag ?? "*all*"]: true }));
  };
  const update = (tag: string, idx: number, patch: Partial<HostRow>) =>
    setHosts({ ...hosts, [tag]: (hosts[tag] ?? []).map((r, i) => (i === idx ? { ...r, ...patch } : r)) }, tag);
  const addRow = (tag: string) => setHosts({ ...hosts, [tag]: [...(hosts[tag] ?? []), blank()] }, tag);
  const removeRow = (tag: string, idx: number) =>
    setHosts({ ...hosts, [tag]: (hosts[tag] ?? []).filter((_, i) => i !== idx) }, tag);
  const move = (tag: string, idx: number, dir: -1 | 1) => {
    const rows = [...(hosts[tag] ?? [])];
    const j = idx + dir;
    if (j < 0 || j >= rows.length) return;
    [rows[idx], rows[j]] = [rows[j], rows[idx]];
    setHosts({ ...hosts, [tag]: rows }, tag);
  };

  const save = async (tag: string | "all") => {
    setSaving(tag === "all" ? "all" : tag);
    try {
      const payload = tag === "all"
        ? Object.fromEntries(Object.entries(hosts).map(([tg, rows]) => [tg, rows.map(denormalize)]))
        : { [tag]: (hosts[tag] ?? []).map(denormalize) };
      await api.put(`/zagros/cores/${effectiveCore}/hosts`, { hosts: payload });
      toast.ok(t("common.saved"));
      setEdited(null);
      setDirty({});
      qc.invalidateQueries({ queryKey: ["zagros", "hosts", effectiveCore] });
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    } finally {
      setSaving(null);
    }
  };

  if (catalogQ.isError) return <ErrorState message={(catalogQ.error as Error).message} onRetry={() => catalogQ.refetch()} />;

  return (
    <div className="space-y-4 animate-fade-up">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="me-auto flex items-center gap-2 text-lg font-bold tracking-tight">
          <ServerCog size={18} className="text-brand" />{t("hosts.title")}
        </h1>
        <Select value={effectiveCore} onChange={(e) => { setCoreId(e.target.value); setEdited(null); setDirty({}); }}
          className="w-48" aria-label={t("core")}>
          {groups.map((g) => (
            <option key={g.core_id} value={g.core_id}>
              {g.name} ({g.core_id})
            </option>
          ))}
        </Select>
        <Button variant="ghost" size="icon" onClick={() => hostsQ.refetch()} aria-label={t("common.refresh")}>
          <RefreshCcw size={15} className={cn(hostsQ.isFetching && "animate-spin")} />
        </Button>
        <Button size="sm" onClick={() => save("all")} loading={saving === "all"}
          disabled={!tags.length}>
          <Save size={14} /> {t("hosts.saveAll")}
        </Button>
      </div>

      <h2 className="pt-1 text-sm font-bold tracking-tight">
        {t("hosts.presentationTitle")}
      </h2>
      <Card className="p-3 text-[12px] leading-5 text-content-3">
        {isXray
          ? t("hosts.xrayHint")
          : t("hosts.engineHint")}
        <div className="mt-2 border-t border-border pt-2">
          <div className="font-semibold text-content-2">{t("hosts.varsTitle")}</div>
          <p>{t("hosts.varsHint")}</p>
          <div className="mt-1.5 flex flex-wrap gap-1" dir="ltr">
            {["{USERNAME}","{user_id}","{DATA_LEFT}","{DATA_USAGE}","{DATA_LIMIT}","{DAYS_LEFT}","{TIME_LEFT}","{EXPIRE_DATE}","{JALALI_EXPIRE_DATE}","{STATUS_EMOJI}","{STATUS_TEXT}","{PROTOCOL}","{TRANSPORT}","{SERVER_IP}","{SERVER_IPV6}"].map((v) => (
              <code key={v} className="rounded bg-surface px-1.5 py-0.5 font-mono text-[11px] text-content-2">{v}</code>
            ))}
          </div>
          <p className="mt-1.5">{t("hosts.rotationHint")}</p>
        </div>
      </Card>

      {hostsQ.isError ? (
        <ErrorState message={(hostsQ.error as Error).message} onRetry={() => hostsQ.refetch()} />
      ) : tags.length === 0 ? (
        <EmptyState title={t("hosts.empty")} hint={t("hosts.emptyHint")} />
      ) : (
        tags.map((tag) => {
          const rows = hosts[tag] ?? [];
          return (
            <Card key={tag} className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge tone="brand">{tag}</Badge>
                  <span className="text-[11px] text-content-3">
                    {rows.length} {t("hosts.entries")}{dirty[tag] ? ` · ${t("hosts.unsaved")}` : ""}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button variant="ghost" size="sm" onClick={() => addRow(tag)}>
                    <Plus size={14} /> {t("hosts.add")}
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => save(tag)}
                    loading={saving === tag} disabled={!dirty[tag] && !dirty["*all*"]}>
                    <Save size={13} /> {t("common.save")}
                  </Button>
                </div>
              </div>

              {rows.length > 0 && (
                <div className="space-y-3">
                  {rows.map((row, idx) => {
                    const ok = allowedFieldsFor(tag);
                    return (
                    <div key={idx} className={cn("rounded-xl border p-3 space-y-3",
                      row.is_disabled ? "border-border opacity-70" : "border-border-strong")}>
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-medium text-content-3">
                          #{idx + 1} · {t("hosts.priority")}{idx === 0 ? ` — ${t("hosts.highest")}` : ""}
                        </span>
                        <div className="flex items-center gap-0.5">
                          <Button variant="ghost" size="icon" aria-label={t("move up")}
                            disabled={idx === 0}
                            onClick={() => move(tag, idx, -1)}>
                            <ChevronUp size={14} />
                          </Button>
                          <Button variant="ghost" size="icon" aria-label={t("move down")}
                            disabled={idx === rows.length - 1}
                            onClick={() => move(tag, idx, 1)}>
                            <ChevronDown size={14} />
                          </Button>
                          <Button variant="ghost" size="icon" aria-label={t("hosts.remove")}
                            onClick={() => removeRow(tag, idx)}>
                            <Trash2 size={14} className="text-danger" />
                          </Button>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                        <Field label={t("hosts.remark")}
                          hint="blank → 🛸 Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]">
                          <Input value={row.remark} placeholder="🛸 Zagros ({USERNAME})"
                            onChange={(e) => update(tag, idx, { remark: e.target.value })} />
                        </Field>
                        <Field label={t("hosts.address")} required
                          hint="blank → {SERVER_IP} (the link's own server address is kept)">
                          <Input value={row.address} dir="ltr"
                            placeholder="{SERVER_IP}, cdn.example.com, edge-*.example.com"
                            onChange={(e) => update(tag, idx, { address: e.target.value })} />
                        </Field>
                        <Field label={t("hosts.port")}>
                          <Input type="number" min={1} max={65535} value={row.port ?? ""}
                            placeholder={t("hosts.portInherit")}
                            onChange={(e) => update(tag, idx, { port: e.target.value === "" ? null : Number(e.target.value) })} />
                        </Field>
                        {/* item 16: only fields this (core, protocol) can apply */}
                        {ok.has("security") && (
                        <Field label={t("hosts.security")}>
                          <Select value={row.security}
                            onChange={(e) => update(tag, idx, { security: e.target.value })}>
                            {SECURITY_OPTIONS.map((s) => <option key={s} value={s}>{s}</option>)}
                          </Select>
                        </Field>)}
                        {ok.has("sni") && (
                        <Field label="SNI">
                          <Input value={row.sni} dir="ltr" placeholder="a.com,b.com"
                            onChange={(e) => update(tag, idx, { sni: e.target.value })} />
                        </Field>)}
                        {ok.has("host") && (
                        <Field label={t("hosts.hostHeader")}>
                          <Input value={row.host} dir="ltr"
                            onChange={(e) => update(tag, idx, { host: e.target.value })} />
                        </Field>)}
                        {ok.has("path") && (
                        <Field label={t("hosts.path")}>
                          <Input value={row.path} dir="ltr" placeholder="/ws"
                            onChange={(e) => update(tag, idx, { path: e.target.value })} />
                        </Field>)}
                        {ok.has("alpn") && (
                        <Field label={t("ALPN")}>
                          <Select value={row.alpn}
                            onChange={(e) => update(tag, idx, { alpn: e.target.value })}>
                            {ALPN_OPTIONS.map((s) => <option key={s} value={s}>{s || "—"}</option>)}
                          </Select>
                        </Field>)}
                        {ok.has("fingerprint") && (
                        <Field label={t("hosts.fingerprint")}>
                          <Select value={row.fingerprint}
                            onChange={(e) => update(tag, idx, { fingerprint: e.target.value })}>
                            {FP_OPTIONS.map((s) => <option key={s} value={s}>{s || "—"}</option>)}
                          </Select>
                        </Field>)}
                        {ok.has("fragment_setting") && (
                        <Field label="fragment">
                          <Input value={row.fragment_setting} dir="ltr"
                            placeholder="10-20,10-20,tlshello"
                            onChange={(e) => update(tag, idx, { fragment_setting: e.target.value })} />
                        </Field>)}
                        {ok.has("noise_setting") && (
                        <Field label="noise">
                          <Input value={row.noise_setting} dir="ltr"
                            onChange={(e) => update(tag, idx, { noise_setting: e.target.value })} />
                        </Field>)}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
                        {ok.has("allowinsecure") && (<>
                        <Switch checked={row.allowinsecure} label="allowInsecure"
                          onChange={(v) => update(tag, idx, { allowinsecure: v })} />
                        <span className="-ms-3 text-[11.5px] text-content-2">allowInsecure</span></>)}
                        {ok.has("mux_enable") && (<>
                        <Switch checked={row.mux_enable} label="mux"
                          onChange={(v) => update(tag, idx, { mux_enable: v })} />
                        <span className="-ms-3 text-[11.5px] text-content-2">mux</span></>)}
                        {ok.has("random_user_agent") && (<>
                        <Switch checked={row.random_user_agent} label={t("random user-agent")}
                          onChange={(v) => update(tag, idx, { random_user_agent: v })} />
                        <span className="-ms-3 text-[11.5px] text-content-2">{t("random UA")}</span></>)}
                        {ok.has("use_sni_as_host") && (<>
                        <Switch checked={row.use_sni_as_host} label={t("use sni as host")}
                          onChange={(v) => update(tag, idx, { use_sni_as_host: v })} />
                        <span className="-ms-3 text-[11.5px] text-content-2">SNI→Host</span></>)}
                        <Switch checked={row.is_disabled} label="disabled"
                          onChange={(v) => update(tag, idx, { is_disabled: v })} />
                        <span className="-ms-3 text-[11.5px] text-content-2">{t("hosts.disabled")}</span>
                      </div>
                      {(["address","sni","host"] as const).filter((f) => String(row[f] ?? "").includes(",")).map((f) => (
                        <div key={f} className="flex flex-wrap items-end gap-2">
                          <Field label={`${t("hosts.rotation")} — ${f}`}>
                            <Select value={String(row[`${f}_selection_mode`] ?? "random")}
                              onChange={(e) => update(tag, idx, { [`${f}_selection_mode`]: e.target.value } as Partial<HostRow>)}>
                              <option value="random">{t("hosts.rotationRandom")}</option>
                              <option value="ttl">{t("hosts.rotationTtl")}</option>
                            </Select>
                          </Field>
                          {row[`${f}_selection_mode`] === "ttl" && (
                            <Field label={t("hosts.rotationTtlSeconds")}>
                              <Input type="number" min={1} max={86400} className="w-28"
                                value={(row[`${f}_selection_ttl`] as number | null) ?? 60}
                                onChange={(e) => update(tag, idx, { [`${f}_selection_ttl`]: e.target.value ? Number(e.target.value) : null } as Partial<HostRow>)} />
                            </Field>
                          )}
                        </div>
                      ))}
                    </div>
                    );
                  })}
                </div>
              )}
            </Card>
          );
        })
      )}

      {/* the operator: the hosts list sits BELOW the add/edit form, not above it. */}
      <ServiceHostsLayer />
    </div>
  );
}
