// Rebecca Clients dialogs (spec §4) — Zagros house style: UserDialog
// (Details / Usage / Links tabs), the single-field quick-edit modal,
// AddTrafficDialog with Rebecca's presets, the QR dialog and the
// Online IPs dialog. All mutations ride /zagros/users (Block B API).
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Dices, Plus, Trash2, X } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "../components/feedback";
import { ConfirmDialog, Dialog } from "../components/overlays";
import {
  Badge, Button, Field, Input, Select, Switch, Tabs, Textarea, cn,
} from "../components/ui";
import { api, ApiError } from "../lib/api";
import { copyText } from "../lib/clipboard";
import { formatBytes, formatDate, useDigits } from "../lib/format";
import { useT } from "../lib/i18n";
import type {
  ClientNextPlan, ClientUser, LabelGroup, ServiceListResponse,
} from "../lib/types";

export const GB = 1024 ** 3;

function errText(e: unknown): string {
  return e instanceof ApiError ? e.message : String(e);
}

function toLocalInput(unixSeconds: number | null): string {
  if (!unixSeconds) return "";
  const d = new Date(unixSeconds * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fromLocalInput(value: string): number | null {
  if (!value) return null;
  const ts = Math.floor(new Date(value).getTime() / 1000);
  return Number.isFinite(ts) ? ts : null;
}

const RESET_STRATEGIES = ["no_reset", "day", "week", "month", "year"];
const ON_HOLD_CHIPS = [7, 30, 60, 90, 180, 365];
// Rebecca's expiry quick-selects (UserDialog.tsx:505-509): exactly
// three, ADDITIVE calendar arithmetic from the currently selected date
// (or now when unset), snapped to end-of-day — not fixed day counts
// from now. (Block C re-check fix: the previous 7/30/90/365-day set
// with an extra "unlimited" chip existed in no Rebecca build.)
const EXPIRE_CHIPS: { amount: number; unit: "month" | "year"; key: string }[] = [
  { amount: 1, unit: "month", key: "userDialog.quickSelectOneMonth" },
  { amount: 3, unit: "month", key: "userDialog.quickSelectThreeMonths" },
  { amount: 1, unit: "year", key: "userDialog.quickSelectOneYear" },
];

function addQuickExpiry(currentLocal: string, amount: number,
                        unit: "month" | "year"): string {
  const base = currentLocal ? new Date(currentLocal) : new Date();
  const d = new Date(base.getTime());
  if (unit === "month") d.setMonth(d.getMonth() + amount);
  else d.setFullYear(d.getFullYear() + amount);
  d.setHours(23, 59, 59, 0);
  return toLocalInput(Math.floor(d.getTime() / 1000));
}

interface PlanDraft {
  data_limit_gb: string;
  expire_days: string;
  add_remaining_traffic: boolean;
  increase_data_limit: boolean;
  start_on_first_connect: boolean;
  fire_on_either: boolean;
  trigger_on: string;
}

const emptyDraft: PlanDraft = {
  data_limit_gb: "", expire_days: "", add_remaining_traffic: false,
  increase_data_limit: false, start_on_first_connect: false,
  fire_on_either: true, trigger_on: "either",
};

export function UserDialog({ open, user, initialTab = 0, onClose, onSaved }: {
  open: boolean;
  user: ClientUser | null;
  initialTab?: number;
  onClose: () => void;
  onSaved: (created?: ClientUser) => void;
}) {
  const t = useT();
  const digits = useDigits();
  const editing = user != null;
  const [tab, setTab] = useState("details");
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");

  const [username, setUsername] = useState("");
  const [status, setStatus] = useState("active");
  const [dataLimitGb, setDataLimitGb] = useState("");
  const [ipLimit, setIpLimit] = useState("");
  const [deviceLimit, setDeviceLimit] = useState("");
  const [speedMbps, setSpeedMbps] = useState("");
  const [expireLocal, setExpireLocal] = useState("");
  const [expirePreset, setExpirePreset] = useState("");
  const [onHold, setOnHold] = useState(false);
  const [onHoldDays, setOnHoldDays] = useState("");
  const [serviceId, setServiceId] = useState<string>("");
  const [resetStrategy, setResetStrategy] = useState("no_reset");
  const [credentialKey, setCredentialKey] = useState("");
  const [keyManual, setKeyManual] = useState(false);
  const [plans, setPlans] = useState<ClientNextPlan[]>([]);
  const [draft, setDraft] = useState<PlanDraft>(emptyDraft);
  const [renewOpen, setRenewOpen] = useState(false);
  const [otherOpen, setOtherOpen] = useState(false);
  const [groupId, setGroupId] = useState<string>("");
  const [tags, setTags] = useState<string[]>([]);
  const [newTag, setNewTag] = useState("");
  const [note, setNote] = useState("");
  const [telegramId, setTelegramId] = useState("");
  const [contactNumber, setContactNumber] = useState("");
  const [templateId, setTemplateId] = useState<string>("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmKind, setConfirmKind] = useState<"reset" | "revoke" | null>(null);

  const servicesQ = useQuery({
    queryKey: ["zagros", "services", "all"],
    queryFn: () => api.get<ServiceListResponse>("/zagros/services?limit=none"),
    enabled: open, staleTime: 15000,
  });
  const groupsQ = useQuery({
    queryKey: ["zagros", "users", "label-groups"],
    queryFn: () => api.get<{ groups: LabelGroup[] }>("/zagros/users/label-groups"),
    enabled: open, staleTime: 15000,
  });
  const tagsQ = useQuery({
    queryKey: ["zagros", "users", "tags"],
    queryFn: () => api.get<{ tags: { name: string; user_count: number }[] }>("/zagros/users/tags"),
    enabled: open, staleTime: 15000,
  });
  const meQ = useQuery({
    queryKey: ["admin", "me-full"],
    queryFn: () => api.get<{ allowed_template_ids?: number[] }>("/admin"),
    enabled: open, staleTime: 30000, retry: false,
  });
  const templatesQ = useQuery({
    queryKey: ["user_templates"],
    queryFn: () => api.get<Array<{ id: number; name: string }>>("/user_templates"),
    enabled: open && (meQ.data?.allowed_template_ids?.length ?? 0) > 0,
    staleTime: 30000,
  });
  const allowedTemplates = useMemo(() => {
    const allowed = meQ.data?.allowed_template_ids ?? [];
    return (templatesQ.data ?? []).filter((tpl) => allowed.includes(tpl.id));
  }, [meQ.data, templatesQ.data]);

  useEffect(() => {
    if (!open) return;
    setTab(initialTab === 1 ? "usage" : initialTab === 2 ? "links" : "details");
    setError(""); setSaved(false);
    if (user) {
      setUsername(user.username);
      setStatus(user.status === "on_hold" ? "on_hold" : user.status);
      setDataLimitGb(user.data_limit ? String(user.data_limit / GB) : "");
      setIpLimit(user.ip_limit ? String(user.ip_limit) : "");
      setDeviceLimit(user.device_limit ? String(user.device_limit) : "");
      setSpeedMbps(user.speed_limit_kbps ? String(user.speed_limit_kbps / 1000) : "");
      setExpireLocal(toLocalInput(user.expire));
      setOnHold(user.status === "on_hold");
      setOnHoldDays(user.on_hold_expire_duration
        ? String(Math.round(user.on_hold_expire_duration / 86400)) : "");
      setServiceId(user.service_id != null ? String(user.service_id) : "");
      setResetStrategy(user.data_limit_reset_strategy || "no_reset");
      setCredentialKey(user.credential_key ?? "");
      setKeyManual(false);
      setPlans(user.next_plans ?? []);
      setGroupId(user.group_id != null ? String(user.group_id) : "");
      setTags(user.tags ?? []);
      setNote(user.note ?? "");
      setTelegramId(user.telegram_id ?? "");
      setContactNumber(user.contact_number ?? "");
      setTemplateId("");
    } else {
      setUsername(""); setStatus("active"); setDataLimitGb("");
      setIpLimit(""); setDeviceLimit(""); setSpeedMbps("");
      setExpireLocal(""); setOnHold(false); setOnHoldDays("");
      setServiceId(""); setResetStrategy("no_reset"); setCredentialKey("");
      setKeyManual(true); setPlans([]); setGroupId(""); setTags([]);
      setNote(""); setTelegramId(""); setContactNumber(""); setTemplateId("");
    }
    setDraft(emptyDraft); setRenewOpen(false); setOtherOpen(false);
  }, [open, user, initialTab]);

  const randomUsername = () => {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
    let out = "";
    for (let i = 0; i < 6; i++) out += chars[Math.floor(Math.random() * chars.length)];
    setUsername(out);
  };

  const addPlan = () => {
    const gb = parseFloat(draft.data_limit_gb);
    const days = parseFloat(draft.expire_days);
    if (!gb && !days) return;
    setPlans((prev) => [...prev, {
      data_limit: gb ? Math.round(gb * GB) : null,
      expire: days ? Math.floor(Date.now() / 1000) + Math.round(days * 86400) : null,
      add_remaining_traffic: draft.add_remaining_traffic,
      increase_data_limit: draft.increase_data_limit,
      start_on_first_connect: draft.start_on_first_connect,
      fire_on_either: draft.fire_on_either,
      trigger_on: draft.trigger_on,
      position: prev.length,
    }]);
    setDraft(emptyDraft);
  };

  const submit = async () => {
    setSaving(true); setError("");
    const body: Record<string, unknown> = {
      data_limit: dataLimitGb ? Math.round(parseFloat(dataLimitGb) * GB) : null,
      ip_limit: ipLimit ? parseInt(ipLimit, 10) : 0,
      device_limit: deviceLimit ? parseInt(deviceLimit, 10) : 0,
      speed_limit_kbps: speedMbps ? Math.round(parseFloat(speedMbps) * 1000) : 0,
      data_limit_reset_strategy: resetStrategy,
      next_plans: plans,
      group_id: groupId ? parseInt(groupId, 10) : null,
      tags,
      note: note || null,
      telegram_id: telegramId || null,
      contact_number: contactNumber || null,
    };
    if (onHold) {
      body.status = "on_hold";
      body.on_hold_expire_duration = onHoldDays
        ? Math.round(parseFloat(onHoldDays) * 86400) : null;
      body.expire = null;
    } else {
      body.expire = fromLocalInput(expireLocal);
      if (editing) body.status = status;
    }
    if (serviceId) body.service_id = parseInt(serviceId, 10);
    else if (editing && user?.service_id != null) body.service_id = null;
    if (editing) {
      if (keyManual && credentialKey !== (user?.credential_key ?? ""))
        body.credential_key = credentialKey || null;
    } else {
      body.username = username;
      if (!onHold) body.status = status === "on_hold" ? "on_hold" : "active";
      if (credentialKey) body.credential_key = credentialKey;
      if (templateId) body.template_id = parseInt(templateId, 10);
    }
    try {
      let created: ClientUser | undefined;
      if (editing) await api.put(`/zagros/users/${user!.username}`, body);
      else created = await api.post<ClientUser>("/zagros/users", body);
      setSaved(true);
      if (created) toast.ok(t("userDialog.userCreated", { username: created.username }));
      onSaved(created);
      setTimeout(onClose, created ? 350 : 1000);
    } catch (e) {
      setError(errText(e));
    } finally {
      setSaving(false);
    }
  };

  const services = servicesQ.data?.services ?? [];
  const noServices = services.length === 0;
  // Ordinary-user fix: on create, preselect the default (or sole) service
  // so the common path is username -> submit; with several services and no
  // default the operator still chooses explicitly (hint below the select).
  useEffect(() => {
    if (!open || editing || serviceId || services.length === 0) return;
    const pick = services.find((s) => s.name === "default" && !s.broken)
      ?? (services.length === 1 && !services[0].broken ? services[0] : null);
    if (pick) setServiceId(String(pick.id));
  }, [open, editing, serviceId, services]);
  const tabItems = editing
    ? [{ id: "details", label: t("details") },
       { id: "usage", label: t("userDialog.usage") },
       { id: "links", label: t("userDialog.links") }]
    : [{ id: "details", label: t("details") }];

  return (
    <Dialog open={open} onClose={onClose} wide
      title={editing ? t("userDialog.editUser") : t("createUser")}
      subtitle={editing ? username : undefined}
      footer={
        <div className="flex w-full items-center gap-2">
          {editing && (
            <>
              <Button variant="ghost" className="text-danger"
                onClick={() => setConfirmDelete(true)}>
                {t("delete")}
              </Button>
              <Button variant="ghost" onClick={() => setConfirmKind("reset")}>
                {t("usersTable.resetUsage")}
              </Button>
              <Button variant="ghost" onClick={() => setConfirmKind("revoke")}>
                {t("usersTable.revokeSub")}
              </Button>
              <span className="flex-1" />
            </>
          )}
          <Button variant="ghost" onClick={onClose}>{t("cancel")}</Button>
          <Button onClick={submit} disabled={saving || (!editing && !serviceId)}>
            {saved ? <Check size={15} /> : null}
            {t("submit")}
          </Button>
        </div>
      }>
      {editing && <Tabs tabs={tabItems} active={tab} onChange={setTab} />}
      {error && <p className="mt-3 rounded-lg bg-danger-soft px-3 py-2 text-xs text-danger">{error}</p>}

      {tab === "details" && (
        <div className="mt-4 space-y-4">
          {editing && user && (user.status === "limited" || user.status === "expired") && (
            <p className="rounded-lg bg-warn-soft px-3 py-2 text-xs text-warn">
              {t(`status.${user.status}`)} — {t("userDialog.statusNotice")}
            </p>
          )}
          {editing && user?.service_id != null && (
            <p className="rounded-lg bg-surface-2 px-3 py-2 text-xs text-content-2">
              {t("userDialog.serviceManaged")}
            </p>
          )}
          {!editing && noServices && (
            <p className="rounded-lg bg-warn-soft px-3 py-2 text-xs text-warn">
              {t("userDialog.noServices")}
            </p>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("username")} required>
              <div className="flex gap-2">
                <Input value={username} disabled={editing}
                  onChange={(e) => setUsername(e.target.value)} />
                {!editing && (
                  <Button type="button" variant="ghost" size="icon"
                    onClick={randomUsername} aria-label={t("userDialog.randomUsername")}>
                    <Dices size={15} />
                  </Button>
                )}
              </div>
            </Field>
            {editing && (
              <Field label={t("usersTable.status")}>
                <Select value={status} onChange={(e) => setStatus(e.target.value)}>
                  <option value="active">{t("status.active")}</option>
                  <option value="disabled">{t("status.disabled")}</option>
                  <option value="on_hold">{t("status.on_hold")}</option>
                </Select>
              </Field>
            )}
            <Field label={t("userDialog.dataLimit")}
              hint={editing && user?.data_limit
                ? `${t("userDialog.remainingData")}: ${formatBytes(Math.max(user.data_limit - user.used_traffic, 0), digits)}`
                : undefined}>
              <Input type="number" min="0" step="any" value={dataLimitGb}
                placeholder={t("unlimited")}
                onChange={(e) => setDataLimitGb(e.target.value)} />
            </Field>
            <Field label={t("userDialog.ipLimit")}>
              <Input type="number" min="0" value={ipLimit}
                onChange={(e) => setIpLimit(e.target.value)} />
            </Field>
            <Field label={t("userDialog.deviceLimit")}>
              <Input type="number" min="0" value={deviceLimit}
                onChange={(e) => setDeviceLimit(e.target.value)} />
            </Field>
            <Field label={t("userDialog.speedLimit")}>
              <Input type="number" min="0" step="any" value={speedMbps}
                placeholder="Mbps"
                onChange={(e) => setSpeedMbps(e.target.value)} />
            </Field>
          </div>

          {/* expiry / on-hold — Rebecca's field order: expiry sits
              between speed and the service selector */}
          <div className="rounded-xl border border-border p-3">
            <Switch checked={onHold} onChange={setOnHold}
              label={t("userDialog.onHold")} />
            {onHold ? (
              <div className="mt-3 space-y-2">
                <Field label={t("userDialog.onHoldDuration")}>
                  <Input type="number" min="0" step="any" value={onHoldDays}
                    onChange={(e) => setOnHoldDays(e.target.value)} />
                </Field>
                <div className="flex flex-wrap gap-1.5">
                  {ON_HOLD_CHIPS.map((d) => (
                    <Button key={d} size="sm" variant="ghost"
                      onClick={() => setOnHoldDays(String(d))}>
                      {digits(String(d))} {t("userDialog.daysShort")}
                    </Button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="mt-3 space-y-2">
                <Field label={t("userDialog.expireDate")}>
                  <Input type="datetime-local" value={expireLocal}
                    onChange={(e) => {
                      setExpireLocal(e.target.value);
                      setExpirePreset("");
                    }} />
                </Field>
                {/* the operator's design call (Block C): the preset row gets a
                    tidy brand-framed container + a clear selected
                    state; values/behaviour stay Rebecca's. */}
                <div className="rounded-xl border border-brand/50 bg-brand-soft/40 p-2">
                  <div className="flex flex-wrap gap-1.5">
                    {EXPIRE_CHIPS.map((chip) => (
                      <button key={chip.key} type="button"
                        className={cn(
                          "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors",
                          expirePreset === chip.key
                            ? "border-brand bg-brand text-brand-content"
                            : "border-border-strong bg-surface-1 text-content-2 hover:border-brand hover:text-brand")}
                        onClick={() => {
                          setExpireLocal(addQuickExpiry(
                            expireLocal, chip.amount, chip.unit));
                          setExpirePreset(chip.key);
                        }}>
                        {t(chip.key as Parameters<typeof t>[0])}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("userDialog.service")} required={!editing}>
              <Select value={serviceId} onChange={(e) => setServiceId(e.target.value)}>
                <option value="">{t("userDialog.noService")}</option>
                {services.map((s) => (
                  <option key={s.id} value={s.id} disabled={s.broken}>
                    {s.name}{s.broken ? ` (${t("services.broken")})` : ""}
                  </option>
                ))}
              </Select>
              {!editing && !serviceId && services.length > 0 && (
                <p className="mt-1 text-[11px] text-warn">{t("userDialog.pickServiceHint")}</p>
              )}
            </Field>
            {dataLimitGb && (
              <Field label={t("userDialog.resetStrategy")}>
                <Select value={resetStrategy} onChange={(e) => setResetStrategy(e.target.value)}>
                  {RESET_STRATEGIES.map((s) => (
                    <option key={s} value={s}>{t(`userDialog.reset.${s}` as Parameters<typeof t>[0])}</option>
                  ))}
                </Select>
              </Field>
            )}
            {!editing && allowedTemplates.length > 0 && (
              <Field label={t("userDialog.template")}>
                <Select value={templateId} onChange={(e) => setTemplateId(e.target.value)}>
                  <option value="">{t("userDialog.noTemplate")}</option>
                  {allowedTemplates.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>{tpl.name}</option>
                  ))}
                </Select>
              </Field>
            )}
          </div>

          {editing && (
            <div className="rounded-xl border border-border p-3">
              <Switch checked={keyManual} onChange={setKeyManual}
                label={t("userDialog.credentialKeyManual")} />
              <Field label={t("userDialog.credentialKey")}>
                <Input value={credentialKey} disabled={!keyManual}
                  onChange={(e) => setCredentialKey(e.target.value)} />
              </Field>
            </div>
          )}
          {!editing && (
            <Field label={t("userDialog.credentialKey")}
              hint={t("userDialog.credentialKeyHint")}>
              <Input value={credentialKey}
                onChange={(e) => setCredentialKey(e.target.value)} />
            </Field>
          )}

          <div className="rounded-xl border border-border">
            <button type="button" className="flex w-full items-center justify-between px-3 py-2.5 text-sm font-medium"
              onClick={() => setRenewOpen((v) => !v)}>
              {t("userDialog.autoRenew")}
              <span className="text-content-3">{renewOpen ? "−" : "+"}</span>
            </button>
            {renewOpen && (
              <div className="space-y-3 border-t border-border px-3 py-3">
                {plans.map((p, i) => (
                  <div key={i} className="flex items-center gap-2 text-xs">
                    <Badge>{digits(String(i + 1))}</Badge>
                    <span className="flex-1">
                      {p.data_limit ? formatBytes(p.data_limit, digits) : "—"}
                      {" · "}
                      {p.expire ? formatDate(p.expire, digits) : "—"}
                    </span>
                    <Button size="icon" variant="ghost"
                      onClick={() => setPlans(plans.filter((_, j) => j !== i))}>
                      <Trash2 size={13} />
                    </Button>
                  </div>
                ))}
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={t("userDialog.dataLimit")}>
                    <Input type="number" min="0" step="any" value={draft.data_limit_gb}
                      onChange={(e) => setDraft({ ...draft, data_limit_gb: e.target.value })} />
                  </Field>
                  <Field label={t("userDialog.planExpireDays")}>
                    <Input type="number" min="0" step="any" value={draft.expire_days}
                      onChange={(e) => setDraft({ ...draft, expire_days: e.target.value })} />
                  </Field>
                </div>
                <div className="flex flex-wrap gap-4">
                  <Switch checked={draft.add_remaining_traffic}
                    onChange={(v) => setDraft({ ...draft, add_remaining_traffic: v })}
                    label={t("userDialog.addRemainingTraffic")} />
                  <Switch checked={draft.increase_data_limit}
                    onChange={(v) => setDraft({ ...draft, increase_data_limit: v })}
                    label={t("userDialog.increaseDataLimit")} />
                  <Switch checked={draft.start_on_first_connect}
                    onChange={(v) => setDraft({ ...draft, start_on_first_connect: v })}
                    label={t("userDialog.startOnFirstConnect")} />
                  <Switch checked={draft.fire_on_either}
                    onChange={(v) => setDraft({ ...draft, fire_on_either: v })}
                    label={t("userDialog.fireOnEither")} />
                </div>
                <Button size="sm" onClick={addPlan}>
                  <Plus size={13} /> {t("userDialog.addPlan")}
                </Button>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-border">
            <button type="button" className="flex w-full items-center justify-between px-3 py-2.5 text-sm font-medium"
              onClick={() => setOtherOpen((v) => !v)}>
              {t("userDialog.otherInfo")}
              <span className="text-content-3">{otherOpen ? "−" : "+"}</span>
            </button>
            {otherOpen && (
              <div className="grid gap-4 border-t border-border px-3 py-3 sm:grid-cols-2">
                <Field label={t("userDialog.group")}>
                  <Select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                    <option value="">{t("userDialog.noGroup")}</option>
                    {(groupsQ.data?.groups ?? []).map((g) => (
                      <option key={g.id} value={g.id}>{g.name}</option>
                    ))}
                  </Select>
                </Field>
                <Field label={t("userDialog.tags")}>
                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-1.5">
                      {tags.map((tag) => (
                        <Badge key={tag}>
                          {tag}
                          <button type="button" className="ms-1"
                            onClick={() => setTags(tags.filter((x) => x !== tag))}>
                            <X size={11} />
                          </button>
                        </Badge>
                      ))}
                    </div>
                    <div className="flex gap-2">
                      <Input value={newTag} onChange={(e) => setNewTag(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && newTag.trim()) {
                            e.preventDefault();
                            setTags([...new Set([...tags, newTag.trim()])]);
                            setNewTag("");
                          }
                        }} />
                      <Select value="" onChange={(e) => {
                        if (e.target.value) setTags([...new Set([...tags, e.target.value])]);
                      }}>
                        <option value="">{t("userDialog.pickTag")}</option>
                        {(tagsQ.data?.tags ?? []).map((tag) => (
                          <option key={tag.name} value={tag.name}>{tag.name}</option>
                        ))}
                      </Select>
                    </div>
                  </div>
                </Field>
                <Field label={t("userDialog.telegramId")}>
                  <Input value={telegramId} onChange={(e) => setTelegramId(e.target.value)} />
                </Field>
                <Field label={t("userDialog.contactNumber")}>
                  <Input value={contactNumber} onChange={(e) => setContactNumber(e.target.value)} />
                </Field>
                <div className="sm:col-span-2">
                  <Field label={t("userDialog.note")}>
                    <Textarea value={note} maxLength={500}
                      onChange={(e) => setNote(e.target.value)} />
                  </Field>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "usage" && user && <UsageTab username={user.username} />}
      {tab === "links" && user && <LinksTab user={user} />}
      {confirmDelete && user && (
        <UserActionConfirm kind="delete" user={user}
          onClose={() => setConfirmDelete(false)}
          onDone={() => { onSaved(); onClose(); }} />
      )}
      {confirmKind && user && (
        <UserActionConfirm kind={confirmKind} user={user}
          onClose={() => setConfirmKind(null)}
          onDone={onSaved} />
      )}
    </Dialog>
  );
}

function UsageTab({ username }: { username: string }) {
  const t = useT();
  const digits = useDigits();
  const [days, setDays] = useState(30);
  const q = useQuery({
    queryKey: ["zagros", "users", "usage", username, days],
    queryFn: () => api.get<{ usages: { node_id: number | null; node_name: string; used_traffic: number }[] }>(
      `/zagros/users/${username}/usage?days=${days}`),
    staleTime: 10000,
  });
  const usages = q.data?.usages ?? [];
  const total = usages.reduce((sum, u) => sum + u.used_traffic, 0);
  const colors = ["var(--brand)", "var(--info)", "var(--ok)", "var(--warn)", "#a78bfa", "#f472b6"];
  let acc = 0;
  const segments = usages.filter((u) => u.used_traffic > 0).map((u, i) => {
    const start = total ? (acc / total) * 360 : 0;
    acc += u.used_traffic;
    const end = total ? (acc / total) * 360 : 0;
    return { ...u, color: colors[i % colors.length], start, end };
  });
  const donut = segments.map((s) => {
    const large = s.end - s.start > 180 ? 1 : 0;
    const r = 52, cx = 60, cy = 60;
    const p = (deg: number) => [cx + r * Math.cos((deg - 90) * Math.PI / 180), cy + r * Math.sin((deg - 90) * Math.PI / 180)];
    const [x1, y1] = p(s.start); const [x2, y2] = p(s.end);
    return <path key={s.node_name} d={`M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2} Z`} fill={s.color} />;
  });
  return (
    <div className="mt-4 space-y-4">
      <div className="flex items-center gap-2">
        {[7, 30, 90].map((d) => (
          <Button key={d} size="sm" variant={days === d ? "primary" : "ghost"}
            onClick={() => setDays(d)}>
            {digits(String(d))} {t("userDialog.daysShort")}
          </Button>
        ))}
        <span className="ms-auto text-sm font-medium">
          {t("usersTable.traffic")}: {formatBytes(total, digits)}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-6">
        <svg width="120" height="120" viewBox="0 0 120 120">
          {total > 0 ? donut : <circle cx="60" cy="60" r="52" fill="var(--surface-2)" />}
        </svg>
        <ul className="space-y-1.5 text-sm">
          {usages.map((u, i) => (
            <li key={u.node_name} className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-sm" style={{ background: colors[i % colors.length] }} />
              <span className="min-w-24">{u.node_name}</span>
              <span className="tabular-nums">{formatBytes(u.used_traffic, digits)}</span>
            </li>
          ))}
          {usages.length === 0 && <li className="text-content-3">{t("userDialog.noUsage")}</li>}
        </ul>
      </div>
    </div>
  );
}

function LinksTab({ user }: { user: ClientUser }) {
  const t = useT();
  const formats = Object.entries(user.subscription_urls ?? {});
  const copyAll = async () => {
    const ok = await copyText((user.links ?? []).join("\n"));
    if (ok) toast.ok(t("copied"));
  };
  return (
    <div className="mt-4 space-y-4">
      <div>
        <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-content-3">
          {t("userDialog.subscriptionLinks")}
        </p>
        <div className="space-y-1.5">
          {user.key_subscription_url && (
            <LinkRow label={t("userDialog.keyLink")} url={user.key_subscription_url} recommended />
          )}
          {formats.map(([fmt, url]) => (
            <LinkRow key={fmt} label={fmt} url={url} />
          ))}
          {formats.length === 0 && user.subscription_url && (
            <LinkRow label="raw" url={user.subscription_url} />
          )}
        </div>
      </div>
      <div>
        <div className="mb-2 flex items-center justify-between">
          <p className="text-xs font-semibold uppercase tracking-wide text-content-3">
            {t("userDialog.configLinks")}
          </p>
          <Button size="sm" variant="ghost" onClick={copyAll}>
            <Copy size={13} /> {t("usersTable.copyConfigs")}
          </Button>
        </div>
        <div className="space-y-1.5">
          {(user.links ?? []).map((link, i) => (
            <LinkRow key={i} label={link.split("://")[0]} url={link} />
          ))}
          {(user.links ?? []).length === 0 && (
            <p className="text-sm text-content-3">{t("userDialog.noLinks")}</p>
          )}
        </div>
      </div>
    </div>
  );
}

function LinkRow({ label, url, recommended }: { label: string; url: string; recommended?: boolean }) {
  const t = useT();
  const copy = async () => {
    if (await copyText(url)) toast.ok(t("copied"));
  };
  return (
    <div className="flex items-center gap-2 rounded-lg bg-surface-2 px-2.5 py-1.5">
      <Badge tone={recommended ? "brand" : "muted"}>{label}</Badge>
      {recommended && <Badge tone="ok">{t("userDialog.recommended")}</Badge>}
      <span className="min-w-0 flex-1 truncate text-xs" dir="ltr">{url}</span>
      <Button size="icon" variant="ghost" onClick={copy} aria-label={t("copy")}>
        <Copy size={13} />
      </Button>
    </div>
  );
}

export function UserQuickEditModal({ target, onClose, onSaved }: {
  target: { user: ClientUser; field: "data_limit" | "expire" } | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [value, setValue] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (!target) return;
    setValue(target.field === "data_limit"
      ? (target.user.data_limit ? String(target.user.data_limit / GB) : "")
      : toLocalInput(target.user.expire));
  }, [target]);
  if (!target) return null;
  const submit = async () => {
    setSaving(true);
    try {
      const body = target.field === "data_limit"
        ? { data_limit: value ? Math.round(parseFloat(value) * GB) : null }
        : { expire: fromLocalInput(value) };
      await api.put(`/zagros/users/${target.user.username}`, body);
      onSaved();
      onClose();
    } catch (e) {
      toast.error(errText(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Dialog open onClose={onClose}
      title={target.field === "data_limit" ? t("usersTable.setDataLimit") : t("usersTable.setExpiry")}
      subtitle={target.user.username}
      footer={
        <div className="flex gap-2">
          <Button variant="ghost" className="flex-1" onClick={onClose}>{t("cancel")}</Button>
          <Button className="flex-1" onClick={submit} disabled={saving}>{t("submit")}</Button>
        </div>
      }>
      <p className="mb-2 text-xs text-content-3">
        {target.field === "data_limit"
          ? `${t("quickEdit.currentLimit")}: ${target.user.data_limit ? formatBytes(target.user.data_limit, digits) : t("quickEdit.unlimited")}`
          : `${t("quickEdit.currentExpiry")}: ${target.user.expire ? formatDate(target.user.expire, digits) : t("quickEdit.unlimited")}`}
      </p>
      <Field label={target.field === "data_limit" ? t("userDialog.dataLimit") : t("userDialog.expireDate")}>
        {target.field === "data_limit"
          ? <Input type="number" min="0" step="any" value={value} onChange={(e) => setValue(e.target.value)} />
          : <Input type="datetime-local" value={value} onChange={(e) => setValue(e.target.value)} />}
      </Field>
      <div className="mt-3 flex flex-wrap gap-1.5">
        {target.field === "expire"
          ? [30, 90, 365].map((days) => (
            <Button key={days} size="sm" variant="ghost" onClick={() => {
              const base = Math.max(Date.now(), (target.user.expire ?? 0) * 1000);
              setValue(toLocalInput(Math.floor(base / 1000) + days * 86400));
            }}>{t("quickEdit.addDays", { days: digits(String(days)) })}</Button>
          ))
          : [10, 20, 50, 100].map((gb) => (
            <Button key={gb} size="sm" variant="ghost" onClick={() => setValue(String(gb))}>
              {digits(String(gb))} GB
            </Button>
          ))}
      </div>
    </Dialog>
  );
}

const TRAFFIC_PRESETS = [10, 20, 50, 100, 512, 1024]; // GB — everyday sale sizes first

export function AddTrafficDialog({ user, onClose, onSaved }: {
  user: ClientUser | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const [custom, setCustom] = useState("");
  const [saving, setSaving] = useState(false);
  if (!user) return null;
  const apply = async (gb: number) => {
    setSaving(true);
    try {
      await api.put(`/zagros/users/${user.username}`, {
        data_limit: (user.data_limit ?? 0) + Math.round(gb * GB),
      });
      toast.ok(t("usersTable.addTrafficSuccess"));
      onSaved();
      onClose();
    } catch (e) {
      toast.error(errText(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("services.userActions.traffic.add")}
      subtitle={user.username}
      footer={<Button variant="ghost" onClick={onClose}>{t("cancel")}</Button>}>
      <p className="text-sm text-content-2">
        {t("usersTable.currentLimit")}: {formatBytes(user.data_limit, digits)}
      </p>
      <div className="mt-3 grid grid-cols-3 gap-2">
        {TRAFFIC_PRESETS.map((gb) => (
          <Button key={gb} variant="ghost" disabled={saving}
            onClick={() => apply(gb)}>
            {gb >= 1024 ? `${digits(String(gb / 1024))} TB` : `${digits(String(gb))} GB`}
          </Button>
        ))}
      </div>
      <div className="mt-3 flex gap-2">
        <Input type="number" min="0" step="any" value={custom}
          placeholder={t("services.userActions.traffic.custom")}
          onChange={(e) => setCustom(e.target.value)} />
        <Button disabled={saving || !custom}
          onClick={() => apply(parseFloat(custom))}>
          {t("add")}
        </Button>
      </div>
    </Dialog>
  );
}

export function QRCodeDialog({ target, onClose }: {
  target: { username: string; links: string[]; subLink: string } | null;
  onClose: () => void;
}) {
  const t = useT();
  const [index, setIndex] = useState(0);
  useEffect(() => { setIndex(0); }, [target]);
  if (!target) return null;
  const all = [...(target.subLink ? [target.subLink] : []), ...target.links];
  const current = all[Math.min(index, all.length - 1)] ?? "";
  const copyCurrent = async () => {
    if (current && await copyText(current)) toast.ok(t("copied"));
  };
  return (
    <Dialog open onClose={onClose} title={t("usersTable.qrCode")} subtitle={target.username}
      footer={
        <div className="flex gap-2">
          <Button variant="ghost" className="flex-1" onClick={onClose}>{t("close")}</Button>
          <Button className="flex-1 whitespace-nowrap" onClick={copyCurrent} disabled={!current}>
            <Copy size={14} /> {t("userDialog.copySubLink")}
          </Button>
        </div>
      }>
      <div className="flex flex-col items-center gap-3">
        <p className="text-center text-xs text-content-3">{t("userDialog.deliverHint")}</p>
        {current
          ? <div className="rounded-xl bg-white p-3"><QRCodeSVG value={current} size={220} /></div>
          : <p className="text-sm text-content-3">{t("userDialog.noLinks")}</p>}
        {all.length > 1 && (
          <div className="flex flex-wrap justify-center gap-1.5">
            {all.map((_, i) => (
              <Button key={i} size="sm" variant={i === index ? "primary" : "ghost"}
                onClick={() => setIndex(i)}>
                {i === 0 && target.subLink ? t("userDialog.subscriptionLinks") : `cfg ${i}`}
              </Button>
            ))}
          </div>
        )}
        <p className="max-w-full truncate text-xs text-content-3" dir="ltr">{current}</p>
      </div>
    </Dialog>
  );
}

export interface IpRecord {
  ip: string;
  operator: string | null;
  connections: number;
  protocols: string[];
  inbound_tags: string[];
  node_names: string[];
  last_seen: string | null;
  assigned_ips: string[];
}

export function OnlineIpsDialog({ username, onClose }: {
  username: string | null;
  onClose: () => void;
}) {
  const t = useT();
  const digits = useDigits();
  const q = useQuery({
    queryKey: ["zagros", "users", "ips", username],
    queryFn: () => api.get<{ records: IpRecord[] }>(`/zagros/users/${username}/ips`),
    enabled: !!username, staleTime: 5000,
  });
  if (!username) return null;
  const records = q.data?.records ?? [];
  const copyIps = async () => {
    if (await copyText(records.map((r) => r.ip).join("\n"))) toast.ok(t("copied"));
  };
  return (
    <Dialog open onClose={onClose} wide title={t("usersTable.getIps")} subtitle={username}
      footer={
        <div className="flex gap-2">
          <Button variant="ghost" className="flex-1" onClick={onClose}>{t("close")}</Button>
          <Button className="flex-1" onClick={copyIps} disabled={records.length === 0}>
            {t("usersTable.copyIps")}
          </Button>
        </div>
      }>
      {q.isLoading ? <p className="text-sm text-content-3">{t("loading")}</p>
        : records.length === 0
          ? <p className="text-sm text-content-3">{t("usersTable.noIps")}</p>
          : (
            <div className="grid gap-2 sm:grid-cols-2">
              {records.map((r) => (
                <div key={r.ip} className="rounded-xl border border-border p-3 text-xs">
                  <p className="font-mono text-sm" dir="ltr">{r.ip}</p>
                  {r.operator && <p className="mt-1 text-content-2">{r.operator}</p>}
                  <p className="mt-1 text-content-3">
                    {t("usersTable.connections")}: {digits(String(r.connections))}
                  </p>
                  {r.protocols.length > 0 && (
                    <p className="text-content-3">{r.protocols.join(", ")}</p>
                  )}
                  {r.inbound_tags.length > 0 && (
                    <p className="text-content-3">{r.inbound_tags.join(", ")}</p>
                  )}
                  {r.node_names.length > 0 && (
                    <p className="text-content-3">{r.node_names.join(", ")}</p>
                  )}
                  {r.last_seen && (
                    <p className="text-content-3">
                      {t("usersTable.lastSeen")}: {r.last_seen.slice(0, 16).replace("T", " ")}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
    </Dialog>
  );
}

export function UserActionConfirm({ kind, user, onClose, onDone }: {
  kind: "reset" | "revoke" | "delete" | null;
  user: ClientUser | null;
  onClose: () => void;
  onDone: () => void;
}) {
  const t = useT();
  const [loading, setLoading] = useState(false);
  if (!kind || !user) return null;
  const titles = {
    reset: t("resetUserUsage.title"),
    revoke: t("revokeUserSub.title"),
    delete: t("deleteUser.title"),
  };
  const prompts = {
    reset: t("resetUserUsage.prompt", { username: user.username }),
    revoke: t("revokeUserSub.prompt", { username: user.username }),
    delete: t("deleteUser.prompt", { username: user.username }),
  };
  const confirm = async () => {
    setLoading(true);
    try {
      if (kind === "reset") await api.post(`/zagros/users/${user.username}/reset`, {});
      else if (kind === "revoke") await api.post(`/zagros/users/${user.username}/revoke_sub`, {});
      else await api.del(`/zagros/users/${user.username}`);
      toast.ok(t(kind === "reset" ? "resetUserUsage.success"
        : kind === "revoke" ? "revokeUserSub.success" : "deleteUser.deleteSuccess",
        { username: user.username }));
      onDone();
      onClose();
    } catch (e) {
      toast.error(errText(e));
    } finally {
      setLoading(false);
    }
  };
  return (
    <ConfirmDialog open onClose={onClose} onConfirm={confirm} loading={loading}
      danger={kind === "delete"}
      title={titles[kind]} body={prompts[kind]}
      confirmLabel={kind === "reset" ? t("reset") : kind === "revoke" ? t("revoke") : t("delete")} />
  );
}
