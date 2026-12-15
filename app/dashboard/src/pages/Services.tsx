// Services — Rebecca's Services section (spec §3.1/§3.2), Zagros house
// style: overview band + toolbar + table with expanded rows, and the
// detail section (Admins / Hosts tabs) below the table. All mutations
// ride the /zagros/services API; the backend enforces sudo on writes.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Eye, Layers, Pencil, Plus, RefreshCcw, RotateCcw, Search, Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "../components/feedback";
import { ConfirmDialog } from "../components/overlays";
import { PaginationBar } from "../components/PaginationBar";
import {
  Badge, Button, Card, EmptyState, Input, Select, Skeleton, Tabs, cn,
} from "../components/ui";
import { api, ApiError } from "../lib/api";
import { formatBytes, formatNumber, useDigits } from "../lib/format";
import { useT } from "../lib/i18n";
import { useAdminPerms } from "../lib/perms";
import type {
  ServiceAdmin,
  ServiceDetail,
  ServiceListResponse,
  ServiceSummary,
} from "../lib/types";
import {
  AdminLimitsDialog, DeleteServiceDialog, GB, MB, ServiceFormDialog,
} from "./ServiceDialogs";

const PAGE_SIZE = 20;
const DIST_COLORS = ["var(--brand)", "var(--info)", "var(--ok)", "var(--warn)"];

export default function Services() {
  const t = useT();
  const digits = useDigits();
  const qc = useQueryClient();
  const perms = useAdminPerms();
  const canEdit = perms.can("services", "edit");

  const [search, setSearch] = useState("");
  const [debounced, setDebounced] = useState("");
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detailTab, setDetailTab] = useState("admins");
  const [formOpen, setFormOpen] = useState(false);
  const [formInitial, setFormInitial] = useState<ServiceDetail | null>(null);
  const [limitsLink, setLimitsLink] = useState<ServiceAdmin | null>(null);
  const [deleteDetail, setDeleteDetail] = useState<ServiceDetail | null>(null);
  const [resetTarget, setResetTarget] = useState<ServiceSummary | null>(null);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    const id = setTimeout(() => { setDebounced(search); setPage(1); }, 300);
    return () => clearTimeout(id);
  }, [search]);

  const listQ = useQuery({
    queryKey: ["zagros", "services", "list", debounced, page],
    queryFn: () => {
      const params = new URLSearchParams({
        offset: String((page - 1) * PAGE_SIZE), limit: String(PAGE_SIZE),
      });
      if (debounced) params.set("name", debounced);
      return api.get<ServiceListResponse>(`/zagros/services?${params}`);
    },
    staleTime: 15000,
  });
  const summaryQ = useQuery({
    queryKey: ["zagros", "services", "summary"],
    queryFn: () => api.get<ServiceListResponse>("/zagros/services?limit=none"),
    staleTime: 15000,
  });
  const detailQ = useQuery({
    queryKey: ["zagros", "services", "detail", selectedId],
    enabled: selectedId != null,
    queryFn: () => api.get<ServiceDetail>(`/zagros/services/${selectedId}`),
    staleTime: 10000,
  });

  const services = listQ.data?.services ?? [];
  const all = summaryQ.data?.services ?? [];
  const detail = detailQ.data ?? null;

  const overview = useMemo(() => {
    const totalHosts = all.reduce((n, s) => n + s.host_count, 0);
    const withHosts = all.filter((s) => s.has_hosts).length;
    const broken = all.filter((s) => s.broken).length;
    const used = all.reduce((n, s) => n + s.used_traffic, 0);
    const lifetime = all.reduce((n, s) => n + s.lifetime_used_traffic, 0);
    const totalUsers = all.reduce((n, s) => n + s.user_count, 0);
    const sorted = [...all].sort((a, b) => b.user_count - a.user_count);
    const top = sorted.slice(0, 4);
    const rest = sorted.slice(4).reduce((n, s) => n + s.user_count, 0);
    const segments = top.map((s, i) => ({
      name: s.name, users: s.user_count, color: DIST_COLORS[i % DIST_COLORS.length],
    }));
    if (rest > 0) segments.push({ name: t("services.other"), users: rest, color: "var(--content-3)" });
    return { count: all.length, totalHosts, withHosts, broken, used, lifetime, totalUsers, segments };
  }, [all, t]);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["zagros", "services"] });
  };

  const fetchDetail = async (id: number): Promise<ServiceDetail | null> => {
    try {
      return await api.get<ServiceDetail>(`/zagros/services/${id}`);
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.fetchFailed"));
      return null;
    }
  };

  const openEdit = async (s: ServiceSummary) => {
    const d = await fetchDetail(s.id);
    if (d) { setFormInitial(d); setFormOpen(true); }
  };
  const openDelete = async (s: ServiceSummary) => {
    const d = await fetchDetail(s.id);
    if (d) setDeleteDetail(d);
  };

  const confirmReset = async () => {
    if (!resetTarget) return;
    setResetting(true);
    try {
      await api.post(`/zagros/services/${resetTarget.id}/reset-usage`);
      toast.ok(t("services.resetSuccess"));
      setResetTarget(null);
      invalidate();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.resetFailed"));
    } finally {
      setResetting(false);
    }
  };

  const rowActions = (s: ServiceSummary) => (
    <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
      <Button variant="ghost" size="icon" aria-label={t("services.view")}
        onClick={() => { setSelectedId(s.id); setDetailTab("admins"); }}>
        <Eye size={15} />
      </Button>
      {canEdit && (
        <>
          <Button variant="ghost" size="icon" aria-label={t("common.edit")}
            onClick={() => openEdit(s)}>
            <Pencil size={15} />
          </Button>
          <Button variant="ghost" size="icon" aria-label={t("services.resetUsage")}
            onClick={() => setResetTarget(s)}>
            <RotateCcw size={15} />
          </Button>
          <Button variant="ghost" size="icon" aria-label={t("common.delete")}
            onClick={() => openDelete(s)}>
            <Trash2 size={15} className="text-danger" />
          </Button>
        </>
      )}
    </div>
  );

  return (
    <div className="space-y-4 animate-fade-up">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="me-auto flex items-center gap-2 text-lg font-bold tracking-tight">
          <Layers size={18} className="text-brand" />{t("services.title")}
        </h1>
        <Button variant="ghost" size="icon" aria-label={t("common.refresh")}
          onClick={() => { listQ.refetch(); summaryQ.refetch(); }}>
          <RefreshCcw size={15} className={cn((listQ.isFetching || summaryQ.isFetching) && "animate-spin")} />
        </Button>
        {canEdit && (
          <Button size="sm" onClick={() => { setFormInitial(null); setFormOpen(true); }}>
            <Plus size={14} /> {t("services.addService")}
          </Button>
        )}
      </div>
      <p className="-mt-2 text-[12.5px] text-content-3">{t("services.subtitle")}</p>

      {/* §3.1 overview band */}
      <Card>
        <div className="grid gap-4 md:grid-cols-3">
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wide text-content-3">
              {t("services.totalUsage")}
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{digits(String(overview.count))}</div>
            <div className="text-[12px] text-content-3">
              {t("services.columns.hosts")}: {digits(String(overview.totalHosts))}
            </div>
            <div className="mt-2 space-y-1 text-[12.5px]">
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full bg-[var(--ok)]" />
                {digits(String(overview.withHosts))}
              </div>
              <div className="flex items-center gap-2 text-danger">
                <span className="h-2 w-2 rounded-full bg-[var(--danger)]" />
                {t("services.brokenCount", { count: overview.broken })}
              </div>
            </div>
          </div>
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wide text-content-3">
              {t("users")}
            </div>
            {overview.totalUsers > 0 ? (
              <>
                <div className="mt-3 flex h-3 w-full overflow-hidden rounded-full bg-surface-3">
                  {overview.segments.map((seg) => (
                    <div key={seg.name} title={`${seg.name}: ${seg.users}`}
                      style={{
                        width: `${(seg.users / overview.totalUsers) * 100}%`,
                        background: seg.color,
                      }} />
                  ))}
                </div>
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-content-3">
                  {overview.segments.map((seg) => (
                    <span key={seg.name} className="inline-flex items-center gap-1.5">
                      <span className="h-2 w-2 rounded-full" style={{ background: seg.color }} />
                      {seg.name} · {digits(String(seg.users))}
                    </span>
                  ))}
                </div>
              </>
            ) : (
              <div className="mt-3 text-[12.5px] text-content-3">—</div>
            )}
          </div>
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wide text-content-3">
              {t("services.columns.usage")}
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">
              {formatBytes(overview.used, digits)}
            </div>
            <div className="text-[12px] text-content-3">
              {t("services.columns.lifetime")}: {formatBytes(overview.lifetime, digits)}
            </div>
          </div>
        </div>
      </Card>

      {/* §3.1 toolbar */}
      <div className="relative max-w-md">
        <Search size={14} className="absolute start-2.5 top-1/2 -translate-y-1/2 text-content-3" />
        <Input value={search} placeholder={t("services.searchServices")} className="ps-8"
          onChange={(e) => setSearch(e.target.value)} />
      </div>

      {/* §3.1 table */}
      <div className="card overflow-hidden">
        <div className="flex border-b border-border bg-surface-1/95 px-1">
          <div className="w-14 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("services.columns.id")}</div>
          <div className="flex-1 px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("services.columns.name")}</div>
          <div className="w-20 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("services.columns.hosts")}</div>
          <div className="w-20 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("users")}</div>
          <div className="w-28 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("services.columns.usage")}</div>
          <div className="hidden w-28 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3 xl:block">{t("services.columns.lifetime")}</div>
          <div className="w-32 flex-none px-3 py-2.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">{t("services.columns.actions")}</div>
        </div>
        {listQ.isLoading ? (
          <div className="space-y-2 p-3">
            {Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}
          </div>
        ) : listQ.isError ? (
          <EmptyState title={t("common.loadFailed")} hint={t("common.tryAgain")} />
        ) : services.length === 0 ? (
          <EmptyState title={t("services.noServicesAvailable")} hint={t("services.emptyHint")} />
        ) : services.map((s) => (
          <div key={s.id} className="border-b border-border/60">
            <div role="button" tabIndex={0}
              className="flex cursor-pointer items-center px-1 transition-colors hover:bg-surface-2/60"
              onClick={() => setExpandedId(expandedId === s.id ? null : s.id)}>
              <div className="w-14 flex-none px-3 py-3 text-[13px] text-content-3">#{s.id}</div>
              <div className="min-w-0 flex-1 px-3 py-3">
                <div className="flex items-center gap-2">
                  <span className="truncate text-[13px] font-medium">{s.name}</span>
                  {!s.has_hosts && <Badge tone="danger">{t("services.broken")}</Badge>}
                </div>
                {s.description && (
                  <div className="truncate text-[11.5px] text-content-3">{s.description}</div>
                )}
              </div>
              <div className="w-20 flex-none px-3 py-3 text-[13px] tabular-nums">{digits(String(s.host_count))}</div>
              <div className="w-20 flex-none px-3 py-3 text-[13px] tabular-nums">{digits(String(s.user_count))}</div>
              <div className="w-28 flex-none px-3 py-3 text-[13px] tabular-nums">{formatBytes(s.used_traffic, digits)}</div>
              <div className="hidden w-28 flex-none px-3 py-3 text-[13px] tabular-nums xl:block">{formatBytes(s.lifetime_used_traffic, digits)}</div>
              <div className="w-32 flex-none px-3 py-3">{rowActions(s)}</div>
            </div>
            {expandedId === s.id && (
              <div className="border-t border-border/60 bg-surface-2/40 px-4 py-3">
                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">
                      {t("services.basicInfo")}
                    </div>
                    <dl className="space-y-1 text-[12.5px]">
                      <div className="flex gap-2"><dt className="text-content-3">{t("services.fields.description")}:</dt><dd>{s.description || "-"}</dd></div>
                      <div className="flex gap-2"><dt className="text-content-3">{t("services.fields.usageCoefficient")}:</dt><dd className="tabular-nums">{s.usage_coefficient}</dd></div>
                      <div className="flex gap-2"><dt className="text-content-3">{t("users")}:</dt><dd className="tabular-nums">{digits(String(s.user_count))}</dd></div>
                      <div className="flex gap-2"><dt className="text-content-3">{t("services.columns.hosts")}:</dt><dd className="tabular-nums">{digits(String(s.host_count))}</dd></div>
                    </dl>
                  </div>
                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-content-3">
                      {t("services.totalUsage")}
                    </div>
                    <dl className="space-y-1 text-[12.5px]">
                      <div className="flex gap-2"><dt className="text-content-3">{t("services.columns.usage")}:</dt><dd className="tabular-nums">{formatBytes(s.used_traffic, digits)}</dd></div>
                      <div className="flex gap-2"><dt className="text-content-3">{t("services.columns.lifetime")}:</dt><dd className="tabular-nums">{formatBytes(s.lifetime_used_traffic, digits)}</dd></div>
                    </dl>
                  </div>
                </div>
                <div className="mt-2 flex justify-end">{rowActions(s)}</div>
              </div>
            )}
          </div>
        ))}
        <PaginationBar page={page} pageSize={PAGE_SIZE}
          total={listQ.data?.total ?? 0} onChange={setPage} />
      </div>

      {/* §3.2 detail section */}
      {selectedId != null && (
        <Card className="p-0">
          <div className="flex flex-wrap items-center gap-2 p-4 pb-0">
            <h2 className="text-[15px] font-bold">{detail?.name ?? "…"}</h2>
            {detail?.description && (
              <span className="text-[12.5px] text-content-3">{detail.description}</span>
            )}
            {detail && (
              <Badge tone="muted">{t("services.usersCount", { count: detail.user_count })}</Badge>
            )}
          </div>
          <div className="p-4">
            <Tabs
              tabs={[
                { id: "admins", label: t("services.admins") },
                { id: "hosts", label: t("services.hosts") },
              ]}
              active={detailTab} onChange={setDetailTab} />
            {detailQ.isLoading ? (
              <Skeleton className="mt-3 h-40 w-full" />
            ) : detailQ.isError ? (
              <EmptyState title={t("common.loadFailed")} hint={t("common.tryAgain")} />
            ) : detail && detailTab === "admins" ? (
              <div className="mt-3 overflow-x-auto">
                {detail.admins.length === 0 ? (
                  <EmptyState title={t("services.noAdmins")} />
                ) : (
                  <table className="w-full text-[12.5px]">
                    <thead>
                      <tr className="border-b border-border text-start text-[11px] uppercase tracking-wide text-content-3">
                        <th className="px-2 py-2 text-start font-semibold">{t("nodes.nodeName")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("services.columns.usage")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("admins.trafficMode")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("admins.dataLimit")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("admins.usersLimit")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("admins.deleteUserUsageLimit")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("services.usageCoefficientColumn")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("services.columns.actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detail.admins.map((link) => (
                        <AdminLinkRow key={link.id} link={link} service={detail}
                          canEdit={canEdit}
                          onEditLimits={() => setLimitsLink(link)}
                          onSaved={invalidate} />
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ) : detail && detailTab === "hosts" ? (
              <div className="mt-3 overflow-x-auto">
                {detail.hosts.length === 0 ? (
                  <EmptyState title={t("services.noHosts")} />
                ) : (
                  <table className="w-full text-[12.5px]">
                    <thead>
                      <tr className="border-b border-border text-[11px] uppercase tracking-wide text-content-3">
                        <th className="px-2 py-2 text-start font-semibold">{t("nodes.nodeName")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("inbound")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("nodes.nodeAddress")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("port")}</th>
                        <th className="px-2 py-2 text-start font-semibold">{t("services.sort")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detail.hosts.map((h) => (
                        <tr key={h.id} className="border-b border-border/60">
                          <td className="px-2 py-2.5 font-medium">{h.remark}</td>
                          <td className="px-2 py-2.5" dir="ltr">
                            {(h.inbound_protocol || "").toUpperCase()} - {h.inbound_tag}
                          </td>
                          <td className="px-2 py-2.5" dir="ltr">{h.address}</td>
                          <td className="px-2 py-2.5 tabular-nums">{h.port ?? "—"}</td>
                          <td className="px-2 py-2.5"><Badge tone="muted">#{h.sort + 1}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ) : null}
          </div>
        </Card>
      )}

      <ServiceFormDialog open={formOpen} initial={formInitial}
        onClose={() => setFormOpen(false)} onSaved={invalidate} />
      <AdminLimitsDialog open={limitsLink != null} link={limitsLink}
        service={detail ?? services.find((s) => s.id === selectedId) ?? null}
        onClose={() => setLimitsLink(null)} onSaved={invalidate} />
      <DeleteServiceDialog open={deleteDetail != null} service={deleteDetail}
        others={all.filter((s) => s.id !== deleteDetail?.id)}
        onClose={() => setDeleteDetail(null)}
        onDeleted={() => {
          if (deleteDetail && selectedId === deleteDetail.id) setSelectedId(null);
          invalidate();
        }} />
      <ConfirmDialog open={resetTarget != null}
        onClose={() => setResetTarget(null)}
        onConfirm={confirmReset}
        title={t("services.resetUsage")}
        body={t("services.resetUsageConfirm", { name: resetTarget?.name ?? t("services.thisService") })}
        confirmLabel={t("services.resetUsage")}
        loading={resetting} />
    </div>
  );
}

// ------------------------------------------------------------------ //
// §3.2 Admins tab — one link row with inline editors
// ------------------------------------------------------------------ //

function AdminLinkRow({ link, service, canEdit, onEditLimits, onSaved }: {
  link: ServiceAdmin;
  service: ServiceDetail;
  canEdit: boolean;
  onEditLimits: () => void;
  onSaved: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [dataLimitGb, setDataLimitGb] = useState(
    link.data_limit == null ? "" : String(Math.round((link.data_limit / GB) * 100) / 100));
  const [usersLimit, setUsersLimit] = useState(
    link.users_limit == null ? "" : String(link.users_limit));
  const [capMb, setCapMb] = useState(
    link.delete_user_usage_limit == null
      ? "" : String(Math.round((link.delete_user_usage_limit / MB) * 100) / 100));
  const [coeffCustom, setCoeffCustom] = useState(link.usage_coefficient != null);
  const [coeff, setCoeff] = useState(
    link.usage_coefficient == null ? "" : String(link.usage_coefficient));
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setDataLimitGb(link.data_limit == null ? "" : String(Math.round((link.data_limit / GB) * 100) / 100));
    setUsersLimit(link.users_limit == null ? "" : String(link.users_limit));
    setCapMb(link.delete_user_usage_limit == null ? "" : String(Math.round((link.delete_user_usage_limit / MB) * 100) / 100));
    setCoeffCustom(link.usage_coefficient != null);
    setCoeff(link.usage_coefficient == null ? "" : String(link.usage_coefficient));
  }, [link]);

  const save = async (fields: Record<string, unknown>) => {
    setBusy(true);
    try {
      await api.put(`/zagros/services/${service.id}/admins/${link.id}/limits`, fields);
      onSaved();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.adminLimitSaveFailed"));
    } finally {
      setBusy(false);
    }
  };

  const resetDeleted = async () => {
    setBusy(true);
    try {
      await api.post(`/zagros/services/${service.id}/admins/${link.id}/reset-deleted-usage`);
      onSaved();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.adminLimitSaveFailed"));
    } finally {
      setBusy(false);
    }
  };

  const usageValue = link.traffic_limit_mode === "created_traffic"
    ? link.created_traffic : link.used_traffic;

  return (
    <tr className="border-b border-border/60 align-top">
      <td className="px-2 py-2.5 font-medium">{link.username}</td>
      <td className="px-2 py-2.5 tabular-nums">
        {formatBytes(usageValue, digits)} / {link.data_limit == null
          ? "∞" : formatBytes(link.data_limit, digits)}
      </td>
      <td className="px-2 py-2.5">
        <Select className="h-8 text-[12.5px]" value={link.traffic_limit_mode} disabled={!canEdit || busy}
          onChange={(e) => save({ traffic_limit_mode: e.target.value })}>
          <option value="used_traffic">{t("nodes.usedTrafficSeries")}</option>
          <option value="created_traffic">{t("myaccount.createdTraffic")}</option>
        </Select>
      </td>
      <td className="px-2 py-2.5">
        <Input type="number" min={0} step="any" value={dataLimitGb}
          disabled={!canEdit || busy} className="h-8 w-24 text-[12.5px]"
          onChange={(e) => setDataLimitGb(e.target.value)}
          onBlur={() => {
            const next = dataLimitGb.trim() === "" ? null : Math.round(Number(dataLimitGb) * GB);
            if (next !== link.data_limit) save({ data_limit: next });
          }} />
      </td>
      <td className="px-2 py-2.5">
        <Input type="number" min={0} step={1} value={usersLimit}
          disabled={!canEdit || busy} className="h-8 w-20 text-[12.5px]"
          onChange={(e) => setUsersLimit(e.target.value.replace(/\D/g, ""))}
          onBlur={() => {
            const next = usersLimit.trim() === "" ? null : parseInt(usersLimit, 10);
            if (next !== link.users_limit) save({ users_limit: next });
          }} />
      </td>
      <td className="px-2 py-2.5">
        <Input type="number" min={0} step="any" value={capMb}
          disabled={!canEdit || busy} className="h-8 w-24 text-[12.5px]"
          onChange={(e) => setCapMb(e.target.value)}
          onBlur={() => {
            const next = capMb.trim() === "" ? null : Math.round(Number(capMb) * MB);
            if (next !== link.delete_user_usage_limit) {
              save({ delete_user_usage_limit: next });
            }
          }} />
      </td>
      <td className="px-2 py-2.5">
        <div className="flex items-center gap-1.5">
          <Select className="h-8 text-[12.5px]" value={coeffCustom ? "custom" : "default"}
            disabled={!canEdit || busy}
            onChange={(e) => {
              const custom = e.target.value === "custom";
              setCoeffCustom(custom);
              if (!custom && link.usage_coefficient != null) {
                save({ usage_coefficient: null });
              }
            }}>
            <option value="default">
              {t("services.usageCoefficientDefault", { value: service.usage_coefficient })}
            </option>
            <option value="custom">{t("services.usageCoefficientCustom")}</option>
          </Select>
          {coeffCustom && (
            <Input type="number" min={0.01} max={100} step={0.01}
              value={coeff} disabled={!canEdit || busy} className="h-8 w-20 text-[12.5px]"
              onChange={(e) => setCoeff(e.target.value)}
              onBlur={() => {
                const next = coeff.trim() === "" ? null : Number(coeff);
                if (next !== link.usage_coefficient) {
                  save({ usage_coefficient: next });
                }
              }} />
          )}
        </div>
        <div className="mt-2 flex flex-col gap-1.5">
          <label className="flex cursor-pointer items-center gap-1.5 text-[11.5px]">
            <input type="checkbox" checked={link.show_user_traffic}
              disabled={!canEdit || busy}
              onChange={(e) => save({ show_user_traffic: e.target.checked })} />
            {t("admins.showUserTraffic")}
          </label>
          <label className="flex cursor-pointer items-center gap-1.5 text-[11.5px]">
            <input type="checkbox" checked={link.delete_user_usage_limit_enabled}
              disabled={!canEdit || busy}
              onChange={(e) => save({
                delete_user_usage_limit_enabled: e.target.checked,
              })} />
            {t("admins.deleteUserUsageCap")}
          </label>
        </div>
      </td>
      <td className="px-2 py-2.5">
        <div className="flex flex-col items-start gap-1">
          <Button variant="ghost" size="sm" disabled={!canEdit} onClick={onEditLimits}>
            {t("services.editAdminLimits")}
          </Button>
          <Button variant="ghost" size="sm" loading={busy}
            disabled={!canEdit || link.deleted_users_usage <= 0}
            onClick={resetDeleted}>
            {t("admins.resetDeletedUsage")}
          </Button>
        </div>
      </td>
    </tr>
  );
}
