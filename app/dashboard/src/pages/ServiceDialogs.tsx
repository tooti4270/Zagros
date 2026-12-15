// Rebecca Services dialogs (spec §3.3–§3.6), Zagros house components:
// the 3-tab create/edit dialog, the per-assignee limits dialog, and the
// delete dialog. Reset-usage uses the shared ConfirmDialog (§3.5).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ArrowUpToLine, Search, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "../components/feedback";
import { Dialog } from "../components/overlays";
import { Badge, Button, Field, Input, Select, Switch, Tabs } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useT } from "../lib/i18n";
import type {
  RHostCandidate,
  RHostView,
  ServiceAdmin,
  ServiceAdminDirectoryEntry,
  ServiceDetail,
  ServiceHostAssignment,
  ServiceSummary,
} from "../lib/types";

export const GB = 1024 * 1024 * 1024;
export const MB = 1024 * 1024;

interface CatalogGroup {
  core_id: string;
  inbounds: Array<{ tag: string; protocol?: string }>;
}

function useCatalog(enabled: boolean) {
  return useQuery({
    queryKey: ["zagros", "inbounds-catalog"],
    enabled,
    queryFn: () => api.get<{ groups: CatalogGroup[] }>("/zagros/inbounds"),
    staleTime: 60000,
  });
}

function protocolOf(groups: CatalogGroup[] | undefined, coreId: string, tag: string): string {
  const group = groups?.find((g) => g.core_id === coreId);
  return group?.inbounds.find((i) => i.tag === tag)?.protocol ?? "";
}

// ------------------------------------------------------------------ //
// §3.3 Create/Edit dialog — Details / Admins / Hosts
// ------------------------------------------------------------------ //

interface SelectedHost {
  key: string;
  rhost_id?: number;
  core_id: string;
  core_host_id?: number;
  legacy_host_id?: number;
  remark: string;
  inbound_tag: string;
  is_disabled: boolean;
}

const rhostKey = (r: RHostView) => `rhost:${r.id}`;
const candKey = (c: RHostCandidate) =>
  `cand:${c.core_id}:${c.core_host_id ?? `legacy-${c.legacy_host_id}`}`;

export function ServiceFormDialog({ open, onClose, initial, onSaved }: {
  open: boolean;
  onClose: () => void;
  initial: ServiceDetail | null;
  onSaved: () => void;
}) {
  const t = useT();
  const qc = useQueryClient();
  const [tab, setTab] = useState("details");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [coefficient, setCoefficient] = useState("");
  const [adminIds, setAdminIds] = useState<number[]>([]);
  const [hosts, setHosts] = useState<SelectedHost[]>([]);
  const [adminSearch, setAdminSearch] = useState("");
  const [hostSearch, setHostSearch] = useState("");
  const [saving, setSaving] = useState(false);
  const [autoBusy, setAutoBusy] = useState(false);

  const adminsQ = useQuery({
    queryKey: ["zagros", "services", "admins"],
    enabled: open,
    queryFn: () => api.get<{ admins: ServiceAdminDirectoryEntry[] }>("/zagros/services/admins"),
    staleTime: 30000,
  });
  const rhostsQ = useQuery({
    queryKey: ["zagros", "services", "rhosts"],
    enabled: open,
    queryFn: () => api.get<{ rhosts: RHostView[]; candidates: RHostCandidate[] }>("/zagros/services/rhosts"),
    staleTime: 30000,
  });
  const catalogQ = useCatalog(open);
  const groups = catalogQ.data?.groups;

  useEffect(() => {
    if (!open) return;
    setTab("details");
    setAdminSearch("");
    setHostSearch("");
    setName(initial?.name ?? "");
    setDescription(initial?.description ?? "");
    setCoefficient(initial ? String(initial.usage_coefficient) : "");
    setAdminIds(initial?.admin_ids ?? []);
    setHosts((initial?.hosts ?? []).map((h) => ({
      key: rhostKey(h),
      rhost_id: h.id,
      core_id: h.core_id,
      remark: h.remark,
      inbound_tag: h.inbound_tag,
      is_disabled: h.is_disabled,
    })));
  }, [open, initial]);

  const admins = adminsQ.data?.admins ?? [];
  const filteredAdmins = useMemo(
    () => admins.filter((a) => a.username.toLowerCase().includes(adminSearch.toLowerCase())),
    [admins, adminSearch]);
  const allSelected = admins.length > 0 && adminIds.length === admins.length;

  const selectedKeys = useMemo(() => new Set(hosts.map((h) => h.key)), [hosts]);
  const available = useMemo(() => {
    const out: SelectedHost[] = [];
    for (const r of rhostsQ.data?.rhosts ?? []) {
      if (r.is_disabled || selectedKeys.has(rhostKey(r))) continue;
      out.push({
        key: rhostKey(r), rhost_id: r.id, core_id: r.core_id,
        remark: r.remark, inbound_tag: r.inbound_tag, is_disabled: r.is_disabled,
      });
    }
    for (const c of rhostsQ.data?.candidates ?? []) {
      if (c.is_disabled || selectedKeys.has(candKey(c))) continue;
      out.push({
        key: candKey(c), core_id: c.core_id, core_host_id: c.core_host_id,
        legacy_host_id: c.legacy_host_id, remark: c.remark,
        inbound_tag: c.inbound_tag, is_disabled: c.is_disabled,
      });
    }
    return out.filter((h) =>
      `${h.remark} ${h.inbound_tag}`.toLowerCase().includes(hostSearch.toLowerCase()));
  }, [rhostsQ.data, selectedKeys, hostSearch]);

  const moveHost = (idx: number, dir: "up" | "down" | "top") => {
    setHosts((cur) => {
      const next = [...cur];
      const j = dir === "top" ? 0 : idx + (dir === "up" ? -1 : 1);
      if (j < 0 || j >= next.length || j === idx) return cur;
      const [item] = next.splice(idx, 1);
      next.splice(j, 0, item);
      return next;
    });
  };

  const autoTag = initial ? `setservice-${initial.id}` : null;
  const autoCreated = Boolean(
    autoTag && groups?.some((g) => g.core_id === "xray"
      && g.inbounds.some((i) => i.tag === autoTag)));

  const autoInbound = async (create: boolean) => {
    if (!initial) return;
    setAutoBusy(true);
    try {
      if (create) await api.post(`/zagros/services/${initial.id}/auto-inbound`);
      else await api.delete(`/zagros/services/${initial.id}/auto-inbound`);
      toast.ok(t(create ? "services.autoInbound.created" : "services.autoInbound.deleted"));
      qc.invalidateQueries({ queryKey: ["zagros", "inbounds-catalog"] });
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message
        : t(create ? "services.autoInbound.createFailed" : "services.autoInbound.deleteFailed"));
    } finally {
      setAutoBusy(false);
    }
  };

  const submit = async () => {
    if (!name.trim()) { toast.error(t("services.validation.nameRequired")); setTab("details"); return; }
    if (!hosts.length) { toast.error(t("services.validation.hostRequired")); setTab("hosts"); return; }
    let coeff = 1;
    if (coefficient.trim() !== "") {
      coeff = Number(coefficient);
      if (!Number.isFinite(coeff) || coeff < 0.01 || coeff > 100) {
        toast.error(t("services.validation.usageCoefficientInvalid"));
        setTab("details");
        return;
      }
    }
    const payloadHosts: ServiceHostAssignment[] = hosts.map((h, i) => ({
      ...(h.rhost_id != null
        ? { rhost_id: h.rhost_id }
        : h.core_host_id != null
          ? { core_id: h.core_id, core_host_id: h.core_host_id }
          : { core_id: h.core_id, legacy_host_id: h.legacy_host_id }),
      sort: i,
    }));
    setSaving(true);
    try {
      if (initial) {
        await api.put(`/zagros/services/${initial.id}`, {
          name: name.trim(), description: description || null,
          usage_coefficient: coeff, admin_ids: adminIds, hosts: payloadHosts,
        });
        toast.ok(t("services.updated"));
      } else {
        await api.post("/zagros/services", {
          name: name.trim(), description: description || null,
          usage_coefficient: coeff, admin_ids: adminIds, hosts: payloadHosts,
        });
        toast.ok(t("services.created"));
      }
      onSaved();
      onClose();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.saveFailed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} wide
      title={initial ? t("services.editTitle") : t("services.createTitle")}
      subtitle={initial?.name}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={submit} loading={saving}>
            {initial ? t("common.save") : t("common.create")}
          </Button>
        </>
      }>
      <Tabs
        tabs={[
          { id: "details", label: t("details") },
          { id: "admins", label: t("services.fields.admins") },
          { id: "hosts", label: t("services.hosts") },
        ]}
        active={tab} onChange={setTab} />

      {tab === "details" && (
        <div className="mt-4 space-y-4">
          <Field label={t("services.fields.name")} required>
            <Input value={name} maxLength={128} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("services.fields.description")}>
            <Input value={description} maxLength={256}
              onChange={(e) => setDescription(e.target.value)} />
          </Field>
          <Field label={t("services.fields.usageCoefficient")}>
            <Input type="number" min={0.01} max={100} step={0.01} placeholder="1"
              value={coefficient} onChange={(e) => setCoefficient(e.target.value)} />
          </Field>
          <div className="rounded-xl border border-border p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-medium">{t("services.autoInbound.title")}</span>
              {initial && (autoCreated
                ? <Badge tone="ok">{t("services.autoInbound.statusCreated")}</Badge>
                : <Badge tone="muted">{t("services.autoInbound.statusMissing")}</Badge>)}
            </div>
            <div className="text-[12px] text-content-3">
              {t("services.autoInbound.tagLabel")}:{" "}
              <span dir="ltr" className="font-mono">
                {autoTag ?? t("services.autoInbound.pendingTag")}
              </span>
            </div>
            <p className="text-[12px] leading-5 text-content-3">{t("services.autoInbound.helper")}</p>
            {!initial && (
              <p className="text-[12px] text-content-3">{t("services.autoInbound.saveFirst")}</p>
            )}
            {initial && (
              <div className="flex gap-2">
                <Button size="sm" variant="secondary" loading={autoBusy}
                  disabled={autoCreated} onClick={() => autoInbound(true)}>
                  {t("services.autoInbound.create")}
                </Button>
                <Button size="sm" variant="ghost" loading={autoBusy}
                  disabled={!autoCreated} onClick={() => autoInbound(false)}>
                  {t("services.autoInbound.delete")}
                </Button>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "admins" && (
        <div className="mt-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13px] font-medium">{t("services.fields.admins")}</span>
            <Badge tone="muted">{adminIds.length} / {admins.length}</Badge>
          </div>
          <p className="text-[12px] text-content-3">{t("services.adminHint")}</p>
          <div className="relative">
            <Search size={14} className="absolute start-2.5 top-1/2 -translate-y-1/2 text-content-3" />
            <Input value={adminSearch} placeholder={t("services.searchAdmins")}
              className="ps-8" onChange={(e) => setAdminSearch(e.target.value)} />
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-[13px]">
            <input type="checkbox" checked={allSelected}
              ref={(el) => { if (el) el.indeterminate = adminIds.length > 0 && !allSelected; }}
              onChange={() => setAdminIds(allSelected ? [] : admins.map((a) => a.id))} />
            {t("services.selectAllAdmins")}
          </label>
          <div className="max-h-[280px] space-y-1 overflow-auto pe-1">
            {filteredAdmins.length === 0 && (
              <p className="py-3 text-center text-[12px] text-content-3">
                {admins.length ? t("services.noAdminsMatching") : t("services.noAdminsFound")}
              </p>
            )}
            {filteredAdmins.map((a) => (
              <label key={a.id}
                className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-[13px] hover:bg-surface-2/60">
                <input type="checkbox" checked={adminIds.includes(a.id)}
                  onChange={() => setAdminIds((cur) => cur.includes(a.id)
                    ? cur.filter((x) => x !== a.id) : [...cur, a.id])} />
                <span className="font-medium">{a.username}</span>
                {a.is_sudo && <Badge tone="muted">sudo</Badge>}
              </label>
            ))}
          </div>
        </div>
      )}

      {tab === "hosts" && (
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div className="space-y-2">
            <span className="text-[13px] font-medium">{t("services.availableHosts")}</span>
            <div className="relative">
              <Search size={14} className="absolute start-2.5 top-1/2 -translate-y-1/2 text-content-3" />
              <Input value={hostSearch} placeholder={t("services.searchHosts")}
                className="ps-8" onChange={(e) => setHostSearch(e.target.value)} />
            </div>
            <div className="max-h-[320px] space-y-1 overflow-auto pe-1">
              {available.length === 0 && (
                <p className="py-3 text-center text-[12px] text-content-3">
                  {hostSearch ? t("services.noHostsMatching") : t("services.noHostsLeft")}
                </p>
              )}
              {available.map((h) => (
                <button key={h.key} type="button"
                  className="block w-full rounded-lg border border-border px-2.5 py-2 text-start hover:bg-surface-2/60"
                  onClick={() => setHosts((cur) => [...cur, h])}>
                  <span className="block truncate text-[13px] font-medium">{h.remark || h.inbound_tag}</span>
                  <span className="block text-[11px] text-content-3" dir="ltr">
                    {protocolOf(groups, h.core_id, h.inbound_tag).toUpperCase()} - {h.inbound_tag}
                  </span>
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-[13px] font-medium">{t("services.selectedHosts")}</span>
              <Badge tone="muted">{hosts.length}</Badge>
            </div>
            <div className="max-h-[320px] space-y-1 overflow-auto pe-1">
              {hosts.length === 0 && (
                <p className="py-3 text-center text-[12px] text-content-3">
                  {t("services.noHostsSelected")}
                </p>
              )}
              {hosts.map((h, idx) => (
                <div key={h.key}
                  className="flex items-center gap-1.5 rounded-lg border border-border px-2.5 py-2">
                  <div className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium">
                      {h.remark || h.inbound_tag}
                    </span>
                    <span className="block text-[11px] text-content-3" dir="ltr">
                      {protocolOf(groups, h.core_id, h.inbound_tag).toUpperCase()} - {h.inbound_tag}
                    </span>
                    {h.is_disabled && <Badge tone="warn">{t("services.hostDisabled")}</Badge>}
                  </div>
                  <Button variant="ghost" size="icon" aria-label={t("services.moveToTop")}
                    disabled={idx === 0} onClick={() => moveHost(idx, "top")}>
                    <ArrowUpToLine size={14} />
                  </Button>
                  <Button variant="ghost" size="icon" aria-label={t("services.moveUp")}
                    disabled={idx === 0} onClick={() => moveHost(idx, "up")}>
                    <ArrowUp size={14} />
                  </Button>
                  <Button variant="ghost" size="icon" aria-label={t("services.moveDown")}
                    disabled={idx === hosts.length - 1} onClick={() => moveHost(idx, "down")}>
                    <ArrowDown size={14} />
                  </Button>
                  <Button variant="ghost" size="icon" aria-label={t("services.removeHost")}
                    onClick={() => setHosts((cur) => cur.filter((_, i) => i !== idx))}>
                    <X size={14} className="text-danger" />
                  </Button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </Dialog>
  );
}

// ------------------------------------------------------------------ //
// §3.4 Per-assignee limits dialog
// ------------------------------------------------------------------ //

const bytesToUnit = (bytes: number | null | undefined, unit: number): string =>
  bytes == null ? "" : String(Math.round((bytes / unit) * 100) / 100);

export function AdminLimitsDialog({ open, onClose, service, link, onSaved }: {
  open: boolean;
  onClose: () => void;
  service: ServiceSummary | null;
  link: ServiceAdmin | null;
  onSaved: () => void;
}) {
  const t = useT();
  const [mode, setMode] = useState("used_traffic");
  const [coeff, setCoeff] = useState("");
  const [dataLimitGb, setDataLimitGb] = useState("");
  const [usersLimit, setUsersLimit] = useState("");
  const [showTraffic, setShowTraffic] = useState(true);
  const [capEnabled, setCapEnabled] = useState(false);
  const [capMb, setCapMb] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open || !link) return;
    setMode(link.traffic_limit_mode ?? "used_traffic");
    setCoeff(link.usage_coefficient == null ? "" : String(link.usage_coefficient));
    setDataLimitGb(bytesToUnit(link.data_limit, GB));
    setUsersLimit(link.users_limit == null ? "" : String(link.users_limit));
    setShowTraffic(link.show_user_traffic);
    setCapEnabled(link.delete_user_usage_limit_enabled);
    setCapMb(bytesToUnit(link.delete_user_usage_limit, MB));
  }, [open, link]);

  const submit = async () => {
    if (!service || !link) return;
    setSaving(true);
    try {
      await api.put(`/zagros/services/${service.id}/admins/${link.id}/limits`, {
        traffic_limit_mode: mode,
        usage_coefficient: coeff.trim() === "" ? null : Number(coeff),
        data_limit: dataLimitGb.trim() === "" ? null : Math.round(Number(dataLimitGb) * GB),
        users_limit: usersLimit.trim() === "" ? null : parseInt(usersLimit, 10),
        show_user_traffic: showTraffic,
        delete_user_usage_limit_enabled: capEnabled,
        delete_user_usage_limit: capMb.trim() === "" ? null : Math.round(Number(capMb) * MB),
      });
      toast.ok(t("common.saved"));
      onSaved();
      onClose();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.adminLimitSaveFailed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose}
      title={`${t("services.editAdminLimits")}${link ? ` - ${link.username}` : ""}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={submit} loading={saving}>{t("common.save")}</Button>
        </>
      }>
      <div className="space-y-4">
        <Field label={t("admins.trafficMode")}>
          <Select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="used_traffic">{t("nodes.usedTrafficSeries")}</option>
            <option value="created_traffic">{t("myaccount.createdTraffic")}</option>
          </Select>
        </Field>
        <Field label={t("services.usageCoefficientColumn")}
          hint={t("services.adminUsageCoefficientHint", { value: service?.usage_coefficient ?? 1 })}>
          <Input type="number" min={0.01} max={100} step={0.01}
            placeholder={String(service?.usage_coefficient ?? 1)}
            value={coeff} onChange={(e) => setCoeff(e.target.value)} />
        </Field>
        <Field label={t("admins.dataLimit")} hint={t("admins.dataLimitHint")}>
          <Input type="number" min={0} step="any" value={dataLimitGb}
            onChange={(e) => setDataLimitGb(e.target.value)} />
        </Field>
        <Field label={t("admins.usersLimit")} hint={t("admins.usersLimitHint")}>
          <Input type="number" min={0} step={1} value={usersLimit}
            onChange={(e) => setUsersLimit(e.target.value.replace(/\D/g, ""))} />
        </Field>
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Switch checked={showTraffic} onChange={setShowTraffic}
              label={t("admins.showUserTraffic")} />
            <span className="text-[13px]">{t("admins.showUserTraffic")}</span>
          </div>
          <div className="flex items-center gap-2">
            <Switch checked={capEnabled} onChange={setCapEnabled}
              label={t("admins.deleteUserUsageCap")} />
            <span className="text-[13px]">{t("admins.deleteUserUsageCap")}</span>
          </div>
          <Field label={t("admins.deleteUserUsageLimit")}>
            <Input type="number" min={0} step="any" disabled={!capEnabled}
              value={capMb} onChange={(e) => setCapMb(e.target.value)} />
          </Field>
        </div>
      </div>
    </Dialog>
  );
}

// ------------------------------------------------------------------ //
// §3.6 Delete dialog
// ------------------------------------------------------------------ //

export function DeleteServiceDialog({ open, onClose, service, others, onDeleted }: {
  open: boolean;
  onClose: () => void;
  service: ServiceDetail | null;
  others: ServiceSummary[];
  onDeleted: () => void;
}) {
  const t = useT();
  const [unlinkAdmins, setUnlinkAdmins] = useState(true);
  const [mode, setMode] = useState<"delete_users" | "transfer_users">("transfer_users");
  const [targetId, setTargetId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open || !service) return;
    setUnlinkAdmins(service.admin_ids.length > 0);
    setMode(service.user_count > 0 ? "transfer_users" : "delete_users");
    setTargetId(others[0]?.id ?? null);
  }, [open, service, others]);

  const hasUsers = (service?.user_count ?? 0) > 0;
  const confirmDisabled = hasUsers && mode === "transfer_users" && !targetId;

  const submit = async () => {
    if (!service) return;
    setBusy(true);
    try {
      await api.del(`/zagros/services/${service.id}`, {
        mode: hasUsers ? mode : "delete_users",
        target_service_id: hasUsers && mode === "transfer_users" ? targetId : null,
        unlink_admins: unlinkAdmins,
      });
      toast.ok(t("services.deleted"));
      onDeleted();
      onClose();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("services.deleteFailed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose}
      title={`${t("services.deleteDialogTitle")}${service ? ` - ${service.name}` : ""}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="danger" onClick={submit} loading={busy}
            disabled={confirmDisabled}>
            {t("common.delete")}
          </Button>
        </>
      }>
      <div className="space-y-4">
        <p className="text-sm text-content-2">
          {t("services.deleteDialogDescription", { name: service?.name ?? "" })}
        </p>
        {(service?.admin_ids.length ?? 0) > 0 ? (
          <label className="flex cursor-pointer items-center gap-2 text-[13px]">
            <input type="checkbox" checked={unlinkAdmins}
              onChange={(e) => setUnlinkAdmins(e.target.checked)} />
            {t("services.unlinkAdminsOption")}
          </label>
        ) : (
          <p className="text-[12px] text-content-3">{t("services.noAdminsLinked")}</p>
        )}
        {hasUsers ? (
          <div className="space-y-3">
            <p className="text-[13px]">
              {t("services.userDeletePrompt", { count: service?.user_count ?? 0 })}
            </p>
            <label className="flex cursor-pointer items-center gap-2 text-[13px]">
              <input type="radio" name="svc-delete-mode" checked={mode === "delete_users"}
                onChange={() => setMode("delete_users")} />
              {t("services.deleteUsersOption")}
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[13px]">
              <input type="radio" name="svc-delete-mode" checked={mode === "transfer_users"}
                disabled={others.length === 0}
                onChange={() => setMode("transfer_users")} />
              {others.length === 0
                ? t("services.transferUsersDisabled")
                : t("services.transferUsersOption")}
            </label>
            {mode === "transfer_users" && others.length > 0 && (
              <Field label={t("services.selectTargetService")}>
                <Select value={targetId ?? ""}
                  onChange={(e) => setTargetId(Number(e.target.value))}>
                  {others.map((s) => (
                    <option key={s.id} value={s.id}>{s.name}</option>
                  ))}
                </Select>
              </Field>
            )}
            {mode === "transfer_users" && (
              <p className="text-[12px] text-content-3">{t("services.transferUsersHint")}</p>
            )}
          </div>
        ) : (
          <p className="text-[12px] text-content-3">{t("services.noUsersLinked")}</p>
        )}
      </div>
    </Dialog>
  );
}
