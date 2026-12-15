// Overview — live system stats, bandwidth graph (polled), cores + nodes at a glance.
// Rebecca-parity item 5: total traffic, status counters, disk gauge and
// the CPU/RAM/disk history chart live here too.
import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowDown, ArrowDownUp, ArrowUp, Cpu, Gauge, HardDrive, History, MemoryStick, Users as UsersIcon, UserCheck, Wifi, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AreaChart } from "../components/charts";
import { Badge, Card, CardHeader, Progress, Skeleton, Stat, StatusDot, cn } from "../components/ui";
import { api } from "../lib/api";
import { useDigits, formatBytes, formatNumber, formatSpeed } from "../lib/format";
import { useT } from "../lib/i18n";
import type { CoreView, Node, NodeList, ResourceHistory, Snapshot, SystemStats } from "../lib/types";

const SAMPLES = 42;

export default function Overview() {
  const t = useT();
  const digits = useDigits();
  const [bandSeries, setBandSeries] = useState<{ rx: number[]; tx: number[] }>({ rx: [], tx: [] });
  const [historyHours, setHistoryHours] = useState(24);

  const system = useQuery({
    queryKey: ["system"],
    queryFn: () => api.get<SystemStats>("/system"),
    refetchInterval: 3000,
    placeholderData: (prev) => prev,
  });
  const snapshot = useQuery({
    queryKey: ["zagros", "snapshot"],
    queryFn: () => api.get<Snapshot>("/zagros/dashboard/snapshot"),
    refetchInterval: 8000,
    retry: false, // sudo surface — non-sudo admins see legacy stats only
  });
  const cores = useQuery({
    queryKey: ["zagros", "cores"],
    queryFn: () => api.get<{ cores: CoreView[] }>("/zagros/cores"),
    refetchInterval: 8000,
    retry: false,
  });
  const nodes = useQuery({
    queryKey: ["zagros", "nodes"],
    queryFn: () => api.get<NodeList>("/zagros/nodes"),
    refetchInterval: 10000,
    retry: false,
  });
  // "Online now" is the presence count the Users page paints as dots — not
  // /system's legacy rollup. Same cache key as Users, so both pages share
  // one poll instead of racing each other.
  const onlineQ = useQuery({
    queryKey: ["users-online"],
    queryFn: () => api.get<{
      states: Record<string, "online" | "offline" | "unknown">;
      counts?: { online: number; offline: number; unknown: number };
      failed_cores: string[];
    }>("/zagros/users/online"),
    refetchInterval: 15000,
    retry: false, // sudo-only surface — non-sudo admins fall back below
  });

  const history = useQuery({
    queryKey: ["zagros", "resources-history", historyHours],
    queryFn: () => api.get<ResourceHistory>(`/zagros/dashboard/resources-history?hours=${historyHours}`),
    refetchInterval: 30000,
    retry: false,
  });

  const sys = system.data;
  // Status counters + traffic totals: the snapshot is the scoped source
  // for resellers; /system carries the same numbers as the fallback when
  // the snapshot surface is unavailable.
  const counters = [
    { key: "active", label: t("status.active"), tone: "ok" as const,
      value: snapshot.data?.users_active ?? sys?.users_active ?? 0 },
    { key: "on_hold", label: t("status.on_hold"), tone: "warn" as const,
      value: snapshot.data?.users_on_hold ?? sys?.users_on_hold ?? 0 },
    { key: "limited", label: t("status.limited"), tone: "warn" as const,
      value: snapshot.data?.users_limited ?? sys?.users_limited ?? 0 },
    { key: "expired", label: t("status.expired"), tone: "danger" as const,
      value: snapshot.data?.users_expired ?? sys?.users_expired ?? 0 },
    { key: "disabled", label: t("status.disabled"), tone: "muted" as const,
      value: snapshot.data?.users_disabled ?? sys?.users_disabled ?? 0 },
  ];
  const trafficTotal = snapshot.data?.usage_total_bytes ?? sys?.total_traffic
    ?? ((sys?.incoming_bandwidth ?? 0) + (sys?.outgoing_bandwidth ?? 0));
  const trafficUp = snapshot.data?.usage_upload_bytes ?? sys?.incoming_bandwidth ?? 0;
  const trafficDown = snapshot.data?.usage_download_bytes ?? sys?.outgoing_bandwidth ?? 0;
  const historyPoints = history.data?.points ?? [];
  const historyCurrent = history.data?.current;
  const onlineNow = onlineQ.data?.counts?.online
    ?? Object.values(onlineQ.data?.states ?? {}).filter((s) => s === "online").length;
  const unknownNow = onlineQ.data?.counts?.unknown
    ?? Object.values(onlineQ.data?.states ?? {}).filter((s) => s === "unknown").length;
  // Presence is sudo-only, so non-sudo admins fall back to the snapshot's
  // 90s rollup — and to "—" when neither surface answered. Never to the
  // legacy 24h number, which counted "seen today" as "connected now".
  const onlineValue = onlineQ.data
    ? formatNumber(onlineNow, digits)
    : snapshot.data
      ? formatNumber(snapshot.data.users_online ?? 0, digits)
      : "—";
  const last = useRef({ rx: 0, tx: 0 });
  useEffect(() => {
    if (!sys) return;
    setBandSeries((prev) => {
      const rx = [...prev.rx, sys.incoming_bandwidth_speed ?? 0].slice(-SAMPLES);
      const tx = [...prev.tx, sys.outgoing_bandwidth_speed ?? 0].slice(-SAMPLES);
      last.current = { rx: sys.incoming_bandwidth ?? 0, tx: sys.outgoing_bandwidth ?? 0 };
      return { rx, tx };
    });
  }, [sys]);

  const loading = system.isLoading;
  const downCores = (cores.data?.cores ?? []).filter(
    (c) => c.enabled !== false && (c.state === "stopped" || c.state === "error"));
  const [gsDismissed, setGsDismissed] = useState(() => {
    try { return localStorage.getItem("zagros.gs.dismissed") === "1"; } catch { return false; }
  });
  const usersTotal = snapshot.data?.users_total ?? sys?.total_user ?? 0;
  const showGettingStarted = !gsDismissed && !loading && usersTotal <= 5;

  return (
    <div className="space-y-5 animate-fade-up">
      {typeof location !== "undefined" && location.protocol === "http:" && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-warn/30 bg-warn-soft px-3 py-2.5 text-[12.5px] leading-6 text-warn">
          <span>{t("security.ssl.banner")}</span>
          <Link to="/settings/security" className="font-medium underline underline-offset-2">
            {t("security.ssl.bannerAction")}
          </Link>
        </div>
      )}
      {downCores.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-danger/30 bg-danger-soft px-3 py-2.5 text-[12.5px] leading-6 text-danger">
          <span>{t("overview.coreDown", {
            count: formatNumber(downCores.length, digits),
            names: downCores.map((c) => c.name || c.id).join("، "),
          })}</span>
          <Link to="/cores" className="font-medium underline underline-offset-2">
            {t("overview.coreDownAction")}
          </Link>
        </div>
      )}
      {showGettingStarted && (
        <Card className="p-4">
          <div className="flex items-start gap-2">
            <h2 className="me-auto text-sm font-bold">{t("overview.gsTitle")}</h2>
            <button type="button" aria-label={t("overview.gsDismiss")}
              className="text-content-3 hover:text-content"
              onClick={() => {
                setGsDismissed(true);
                try { localStorage.setItem("zagros.gs.dismissed", "1"); } catch { /* ignore */ }
              }}>
              <X size={15} />
            </button>
          </div>
          <ol className="mt-2 list-decimal space-y-1 ps-5 text-[12.5px] leading-6 text-content-2">
            <li>{t("overview.gs1")}</li>
            <li>{t("overview.gs2")}</li>
            <li>{t("overview.gs3")}</li>
            <li>{t("overview.gs4")}</li>
          </ol>
          <div className="mt-3 flex flex-wrap gap-2">
            <Link to="/users" className="rounded-xl bg-brand px-3 py-1.5 text-xs font-medium text-brand-content">
              {t("overview.gsAddUser")}
            </Link>
            <Link to="/inbounds" className="rounded-xl border border-border px-3 py-1.5 text-xs font-medium">
              {t("overview.gsInbounds")}
            </Link>
            <button type="button" className="rounded-xl px-3 py-1.5 text-xs text-content-3"
              onClick={() => {
                setGsDismissed(true);
                try { localStorage.setItem("zagros.gs.dismissed", "1"); } catch { /* ignore */ }
              }}>
              {t("overview.gsDismiss")}
            </button>
          </div>
        </Card>
      )}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {loading ? Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-[76px]" />) : (
          <>
            <Stat icon={<UsersIcon size={19} />} label={t("overview.users")}
              value={formatNumber(sys?.total_user ?? snapshot.data?.users_total ?? 0, digits)}
              sub={`${t("overview.activeUsers")}: ${formatNumber(sys?.users_active ?? snapshot.data?.users_active ?? 0, digits)}`} />
            <Stat icon={<UserCheck size={19} />} tone="ok" label={t("overview.onlineNow")}
              value={onlineValue}
              sub={onlineQ.data && unknownNow
                ? `${t("overview.presenceUnknown")}: ${formatNumber(unknownNow, digits)}`
                : undefined} />
            <Stat icon={<ArrowDown size={19} />} tone="default" label={t("overview.incoming")}
              value={formatSpeed(sys?.incoming_bandwidth_speed ?? 0, digits)}
              sub={formatBytes(sys?.incoming_bandwidth ?? 0, digits)} />
            <Stat icon={<ArrowUp size={19} />} tone="warn" label={t("overview.outgoing")}
              value={formatSpeed(sys?.outgoing_bandwidth_speed ?? 0, digits)}
              sub={formatBytes(sys?.outgoing_bandwidth ?? 0, digits)} />
          </>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title={<span className="inline-flex items-center gap-2"><UsersIcon size={16} className="text-brand" />{t("overview.userStatus")}</span>} />
          {loading ? <Skeleton className="h-[64px]" /> : (
            <div className="grid grid-cols-3 gap-3 sm:grid-cols-5">
              {counters.map((c) => (
                <div key={c.key} className="rounded-xl border border-border bg-surface-2 px-3 py-2.5 text-center">
                  <div className="text-xl font-bold tabular-nums">{formatNumber(c.value, digits)}</div>
                  <div className="mt-0.5 flex items-center justify-center gap-1.5 text-[11px] text-content-3">
                    <StatusDot tone={c.tone} />{c.label}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card>
          <CardHeader title={<span className="inline-flex items-center gap-2"><ArrowDownUp size={16} className="text-brand" />{t("overview.totalTraffic")}</span>} />
          {loading ? <Skeleton className="h-[64px]" /> : (
            <div className="px-1 py-1 text-center">
              <div className="text-2xl font-bold tabular-nums">{formatBytes(trafficTotal, digits)}</div>
              <div className="mt-1.5 flex items-center justify-center gap-4 text-[11px] text-content-3">
                <span className="tabular-nums">↑ {t("statistics.upload")}: {formatBytes(trafficUp, digits)}</span>
                <span className="tabular-nums">↓ {t("statistics.download")}: {formatBytes(trafficDown, digits)}</span>
              </div>
            </div>
          )}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title={<span className="inline-flex items-center gap-2"><Activity size={16} className="text-brand" />{t("overview.bandwidth")}</span>}
            subtitle={<span className="tabular-nums">↓ {formatSpeed(sys?.incoming_bandwidth_speed ?? 0, digits)} · ↑ {formatSpeed(sys?.outgoing_bandwidth_speed ?? 0, digits)}</span>} />
          {loading ? <Skeleton className="h-[120px]" /> : (
            <AreaChart
              series={[bandSeries.rx, bandSeries.tx]}
              colors={["var(--brand)", "var(--warn)"]}
              labels={[t("overview.incoming"), t("overview.outgoing")]}
            />
          )}
        </Card>

        <Card>
          <CardHeader title={<span className="inline-flex items-center gap-2"><Gauge size={16} className="text-brand" />{t("overview.system")}</span>} />
          {loading ? <Skeleton className="h-[120px]" /> : (
            <div className="space-y-4">
              <div>
                <div className="mb-1 flex justify-between text-[11px] text-content-3">
                  <span className="inline-flex items-center gap-1"><MemoryStick size={12} />{t("overview.memory")}</span>
                  <span className="tabular-nums">{formatBytes(sys?.mem_used ?? 0, digits)} / {formatBytes(sys?.mem_total ?? 0, digits)}</span>
                </div>
                <Progress value={sys?.mem_total ? (sys.mem_used / sys.mem_total) * 100 : 0} />
              </div>
              <div>
                <div className="mb-1 flex justify-between text-[11px] text-content-3">
                  <span className="inline-flex items-center gap-1"><Cpu size={12} />{t("overview.cpu")} ({digits(String(sys?.cpu_cores ?? 0))})</span>
                  <span className="tabular-nums">{digits((sys?.cpu_usage ?? 0).toFixed(0))}%</span>
                </div>
                <Progress value={sys?.cpu_usage ?? 0} tone="warn" />
              </div>
              <div>
                <div className="mb-1 flex justify-between text-[11px] text-content-3">
                  <span className="inline-flex items-center gap-1"><HardDrive size={12} />{t("overview.disk")}</span>
                  <span className="tabular-nums">{formatBytes(sys?.disk_used ?? historyCurrent?.disk_used ?? 0, digits)} / {formatBytes(sys?.disk_total ?? historyCurrent?.disk_total ?? 0, digits)}</span>
                </div>
                <Progress value={(sys?.disk_total ?? historyCurrent?.disk_total)
                  ? ((sys?.disk_used ?? historyCurrent?.disk_used ?? 0) / (sys?.disk_total ?? historyCurrent?.disk_total ?? 1)) * 100
                  : 0} tone="ok" />
              </div>
              <div className="flex items-center justify-between border-t border-border pt-3 text-[11px] text-content-3">
                <span>{t("overview.version")}: <span className="font-medium text-content">{sys?.version ?? "—"}</span></span>
                <span>{t("overview.live")}: <span className="text-content tabular-nums">
                  {t("overview.sessionsShort")} {formatNumber(snapshot.data?.sessions_active ?? 0, digits)} · {t("overview.devicesShort")} {formatNumber(snapshot.data?.devices_active ?? 0, digits)}
                </span></span>
              </div>
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader
          title={<span className="inline-flex items-center gap-2"><History size={16} className="text-brand" />{t("overview.resourceHistory")}</span>}
          actions={(
            <div className="flex gap-1">
              {[{ h: 1, label: t("overview.lastHour") }, { h: 6, label: t("overview.last6Hours") }, { h: 24, label: t("overview.last24Hours") }].map((r) => (
                <button key={r.h} type="button" onClick={() => setHistoryHours(r.h)}
                  className={cn("rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors",
                    historyHours === r.h ? "bg-brand-soft text-brand" : "text-content-3 hover:bg-surface-2 hover:text-content")}>
                  {r.label}
                </button>
              ))}
            </div>
          )} />
        {history.isLoading ? <Skeleton className="h-[120px]" /> : historyPoints.length < 2 ? (
          <p className="py-8 text-center text-xs text-content-3">{t("overview.collectingHistory")}</p>
        ) : (
          <AreaChart
            series={[
              historyPoints.map((p) => p.cpu),
              historyPoints.map((p) => p.mem),
              historyPoints.map((p) => p.disk),
            ]}
            colors={["var(--brand)", "var(--warn)", "var(--ok)"]}
            maxValue={100}
            labels={[
              `${t("overview.cpu")} ${digits((historyCurrent?.cpu ?? 0).toFixed(0))}%`,
              `${t("overview.memory")} ${digits((historyCurrent?.mem ?? 0).toFixed(0))}%`,
              `${t("overview.disk")} ${digits((historyCurrent?.disk ?? 0).toFixed(0))}%`,
            ]}
          />
        )}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title={<Link to="/cores" className="inline-flex items-center gap-2 hover:text-brand"><Cpu size={16} className="text-brand" />{t("overview.cores")}</Link>}
            actions={<Link to="/cores"><Badge tone="brand">{t("manage")}</Badge></Link>} />
          {cores.isLoading ? <Skeleton className="h-20" /> : cores.isError ? (
            <p className="py-6 text-center text-xs text-content-3">{t("Core inventory requires a sudo admin.")}</p>
          ) : !cores.data?.cores?.length ? (
            <p className="py-6 text-center text-xs text-content-3">{t("No cores installed — install one from the Cores page.")}</p>
          ) : (
            <ul className="divide-y divide-border">
              {cores.data.cores.map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 py-2.5">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <StatusDot tone={c.state === "running" ? "ok" : c.state === "error" ? "danger" : "muted"} pulse={c.state === "running"} />
                    <span className="truncate font-medium">{c.name || c.id}</span>
                    <Badge tone="muted">{c.id}</Badge>
                  </div>
                  <div className="flex items-center gap-2 text-[11px] text-content-3">
                    <span className="tabular-nums" title={c.version_reason ?? undefined}>{c.core_version ?? "unknown"}</span>
                    <Badge tone={c.state === "running" ? "ok" : c.enabled ? "info" : "muted"} dot>
                      {c.state}{c.health && c.state === "running" ? ` · ${c.health}` : ""}
                    </Badge>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <CardHeader
            title={<Link to="/nodes" className="inline-flex items-center gap-2 hover:text-brand"><Wifi size={16} className="text-brand" />{t("overview.nodes")}</Link>}
            actions={<Link to="/nodes"><Badge tone="brand">{t("manage")}</Badge></Link>} />
          {nodes.isLoading ? <Skeleton className="h-20" /> : nodes.isError || !nodes.data?.nodes?.length ? (
            <p className="py-6 text-center text-xs text-content-3">{t("Master node only — add remote nodes from the Nodes page.")}</p>
          ) : (
            <ul className="divide-y divide-border">
              {(nodes.data?.nodes ?? []).map((n) => (
                <li key={n.id} className="flex items-center justify-between gap-3 py-2.5">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <StatusDot tone={n.status === "connected" ? "ok" : n.status === "disabled" ? "muted" : "danger"} pulse={n.status === "connected"} />
                    <span className="truncate font-medium">{n.name}</span>
                    <span className="truncate text-[11px] text-content-3">{n.address}:{n.port}</span>
                  </div>
                  <span className={cn("text-[11px] tabular-nums text-content-3")}>{n.agent_version ?? ""}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
