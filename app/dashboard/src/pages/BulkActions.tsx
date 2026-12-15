// Bulk actions — Rebecca's AdvancedUserActions (spec §6) as a page:
// targeting (who) + one of the 17 actions + a confirm step, with the
// session's recent runs (max 8) kept alongside. The engine is
// POST /zagros/users/actions (Block B); validation errors come back
// with Rebecca's verbatim messages.
import { useQuery } from "@tanstack/react-query";
import { History, Play, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "../components/feedback";
import { ConfirmDialog } from "../components/overlays";
import {
  Badge, Button, Card, Field, Input, Select, Switch, Textarea,
} from "../components/ui";
import { api, ApiError } from "../lib/api";
import { useDigits } from "../lib/format";
import { useT } from "../lib/i18n";
import { useAdminPerms } from "../lib/perms";
import type {
  BulkActionResult, LabelGroup, ServiceListResponse,
} from "../lib/types";

const ACTIONS = [
  "extend_expire", "reduce_expire", "multiply_expire", "divide_expire",
  "increase_traffic", "decrease_traffic", "multiply_traffic",
  "divide_traffic", "cleanup_status", "activate_users", "disable_users",
  "change_service", "delete_users", "set_group", "clear_group",
  "add_tags", "remove_tags",
] as const;

const STATUSES = ["active", "disabled", "limited", "expired", "on_hold"];

interface Run {
  at: string;
  action: string;
  ok: boolean;
  detail: string;
  count?: number;
}

const RUNS_KEY = "zagros.bulk.runs";

function loadRuns(): Run[] {
  try { return JSON.parse(localStorage.getItem(RUNS_KEY) || "[]"); }
  catch { return []; }
}

export default function BulkActions() {
  const t = useT();
  const digits = useDigits();
  const perms = useAdminPerms();
  const canEdit = perms.can("users", "edit");

  const [action, setAction] = useState<string>("extend_expire");
  const [usernamesText, setUsernamesText] = useState("");
  const [adminUsername, setAdminUsername] = useState("");
  const [serviceId, setServiceId] = useState("");
  const [serviceIsNull, setServiceIsNull] = useState(false);
  const [scope, setScope] = useState<string[]>([]);
  const [statuses, setStatuses] = useState<string[]>(["expired", "limited"]);
  const [lastOnlineDays, setLastOnlineDays] = useState("");
  const [statusAgeDays, setStatusAgeDays] = useState("");
  const [createdBeforeDays, setCreatedBeforeDays] = useState("");
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [tagsText, setTagsText] = useState("");
  const [tagMatch, setTagMatch] = useState("any");
  const [days, setDays] = useState("");
  const [factor, setFactor] = useState("");
  const [gigabytes, setGigabytes] = useState("");
  const [targetServiceId, setTargetServiceId] = useState("");
  const [targetGroupId, setTargetGroupId] = useState("");
  const [targetTagsText, setTargetTagsText] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [preview, setPreview] = useState<BulkActionResult | null>(null);
  const [previewOnly, setPreviewOnly] = useState(false);
  const [confirmAll, setConfirmAll] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [running, setRunning] = useState(false);
  const [runs, setRuns] = useState<Run[]>(loadRuns);

  const servicesQ = useQuery({
    queryKey: ["zagros", "services", "all"],
    queryFn: () => api.get<ServiceListResponse>("/zagros/services?limit=none"),
    staleTime: 15000,
  });
  const groupsQ = useQuery({
    queryKey: ["zagros", "users", "label-groups"],
    queryFn: () => api.get<{ groups: LabelGroup[] }>("/zagros/users/label-groups"),
    staleTime: 15000,
  });

  const payload = useMemo(() => {
    const body: Record<string, unknown> = { action };
    const usernames = usernamesText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (usernames.length) body.usernames = usernames;
    if (adminUsername) body.admin_username = adminUsername;
    if (serviceId) body.service_id = parseInt(serviceId, 10);
    else if (serviceIsNull) body.service_id_is_null = true;
    if (scope.length) body.scope = scope;
    if (action === "cleanup_status") body.statuses = statuses;
    if (lastOnlineDays) body.last_online_days = parseInt(lastOnlineDays, 10);
    if (statusAgeDays) body.status_age_days = parseInt(statusAgeDays, 10);
    if (createdBeforeDays) body.created_before_days = parseInt(createdBeforeDays, 10);
    if (groupIds.length) body.group_ids = groupIds.map((g) => parseInt(g, 10));
    const tags = tagsText.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
    if (tags.length) { body.tags = tags; body.tag_match = tagMatch; }
    if (days) body.days = parseInt(days, 10);
    if (factor) body.factor = parseFloat(factor);
    if (gigabytes) body.gigabytes = parseFloat(gigabytes);
    if (action === "change_service" && targetServiceId)
      body.target_service_id = parseInt(targetServiceId, 10);
    if (action === "set_group" && targetGroupId)
      body.target_group_id = parseInt(targetGroupId, 10);
    if (action === "add_tags" || action === "remove_tags")
      body.target_tags = targetTagsText.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
    return body;
  }, [action, usernamesText, adminUsername, serviceId, serviceIsNull, scope,
      statuses, lastOnlineDays, statusAgeDays, createdBeforeDays, groupIds,
      tagsText, tagMatch, days, factor, gigabytes, targetServiceId,
      targetGroupId, targetTagsText]);

  const needsDays = ["extend_expire", "reduce_expire", "cleanup_status"].includes(action);
  const needsFactor = ["multiply_expire", "divide_expire", "multiply_traffic", "divide_traffic"].includes(action);
  const needsGb = ["increase_traffic", "decrease_traffic"].includes(action);

  const record = (run: Run) => {
    const next = [run, ...runs].slice(0, 8);
    setRuns(next);
    try { localStorage.setItem(RUNS_KEY, JSON.stringify(next)); } catch { /* ignore */ }
  };

  // Safety batch: EVERY action previews first (dry_run) — the confirm
  // dialog lists the exact users; an empty target means ALL users and
  // needs the explicit checkbox before the server accepts confirm_all.
  const openPreview = async (only: boolean) => {
    setPreviewing(true);
    try {
      const res = await api.post<BulkActionResult>("/zagros/users/actions",
        { ...payload, dry_run: true });
      setPreview(res);
      setPreviewOnly(only);
      setConfirmAll(false);
      setConfirmOpen(true);
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : String(e));
    } finally {
      setPreviewing(false);
    }
  };

  const execute = async () => {
    setRunning(true);
    try {
      const res = await api.post<BulkActionResult>("/zagros/users/actions",
        preview?.all_users ? { ...payload, confirm_all: true } : payload);
      record({ at: new Date().toLocaleTimeString(), action, ok: true,
               detail: res.detail, count: res.count });
      toast.ok(`${res.detail} — ${digits(String(res.count))}`);
    } catch (e) {
      const message = e instanceof ApiError ? e.message : String(e);
      record({ at: new Date().toLocaleTimeString(), action, ok: false, detail: message });
      toast.error(message);
    } finally {
      setRunning(false);
      setConfirmOpen(false);
    }
  };

  if (!canEdit) {
    return (
      <Card className="flex flex-col items-center gap-2 p-10 text-center">
        <ShieldAlert size={28} className="text-content-3" />
        <p className="text-sm text-content-2">{t("bulkActions.noPermission")}</p>
      </Card>
    );
  }

  return (
    <div className="space-y-4 animate-fade-up">
      <div>
        <h1 className="text-xl font-bold tracking-tight">{t("bulkActions.title")}</h1>
        <p className="text-xs text-content-3">{t("bulkActions.subtitle")}</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <div className="space-y-4">
          <Card className="p-4">
            <p className="mb-1 text-sm font-semibold">{t("bulkActions.edit.who")}</p>
            <p className="mb-3 text-xs text-content-3">{t("bulkActions.edit.whoHelp")}</p>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <Field label={t("bulkActions.create.listLabel")}
                  hint={t("bulkActions.create.listHelp")}>
                  <Textarea value={usernamesText} rows={3}
                    placeholder={t("bulkActions.create.listPlaceholder")}
                    onChange={(e) => setUsernamesText(e.target.value)} />
                </Field>
              </div>
              {perms.isSudo && (
                <Field label={t("usersTable.admin")}>
                  <Input value={adminUsername} onChange={(e) => setAdminUsername(e.target.value)} />
                </Field>
              )}
              <Field label={t("userDialog.service")}>
                <Select value={serviceId} onChange={(e) => setServiceId(e.target.value)}>
                  <option value="">{t("filters.advanced.serviceAll")}</option>
                  {(servicesQ.data?.services ?? []).map((s) => (
                    <option key={s.id} value={s.id}>{s.name}</option>
                  ))}
                </Select>
              </Field>
              <div className="flex items-end pb-1">
                <Switch checked={serviceIsNull} onChange={setServiceIsNull}
                  label={t("bulkActions.noService")} />
              </div>
              <Field label={t("bulkActions.scope")}>
                <div className="flex flex-wrap gap-2 pt-1">
                  {STATUSES.map((s) => (
                    <label key={s} className="flex items-center gap-1 text-xs">
                      <input type="checkbox" checked={scope.includes(s)}
                        onChange={(e) => setScope(e.target.checked
                          ? [...scope, s] : scope.filter((x) => x !== s))} />
                      {t(`status.${s}` as Parameters<typeof t>[0])}
                    </label>
                  ))}
                </div>
              </Field>
              <Field label={t("bulkActions.groupFilter")}>
                <div className="flex flex-wrap gap-2 pt-1">
                  <label className="flex items-center gap-1 text-xs">
                    <input type="checkbox" checked={groupIds.includes("-1")}
                      onChange={(e) => setGroupIds(e.target.checked
                        ? [...groupIds, "-1"] : groupIds.filter((x) => x !== "-1"))} />
                    {t("userDialog.noGroup")}
                  </label>
                  {(groupsQ.data?.groups ?? []).map((g) => (
                    <label key={g.id} className="flex items-center gap-1 text-xs">
                      <input type="checkbox" checked={groupIds.includes(String(g.id))}
                        onChange={(e) => setGroupIds(e.target.checked
                          ? [...groupIds, String(g.id)] : groupIds.filter((x) => x !== String(g.id)))} />
                      {g.name}
                    </label>
                  ))}
                </div>
              </Field>
              <Field label={t("userDialog.tags")}>
                <Input value={tagsText} onChange={(e) => setTagsText(e.target.value)}
                  placeholder="tag1, tag2" />
              </Field>
              <Field label={t("users.tagMatchAll")}>
                <Select value={tagMatch} onChange={(e) => setTagMatch(e.target.value)}>
                  <option value="any">{t("bulkActions.tagMatch.any")}</option>
                  <option value="all">{t("bulkActions.tagMatch.all")}</option>
                </Select>
              </Field>
              <Field label={t("bulkActions.delete.lastOnline")}>
                <Input type="number" min="1" value={lastOnlineDays}
                  onChange={(e) => setLastOnlineDays(e.target.value)} />
              </Field>
              <Field label={t("bulkActions.statusAge")}>
                <Input type="number" min="1" value={statusAgeDays}
                  onChange={(e) => setStatusAgeDays(e.target.value)} />
              </Field>
              <Field label={t("bulkActions.createdBefore")}>
                <Input type="number" min="1" value={createdBeforeDays}
                  onChange={(e) => setCreatedBeforeDays(e.target.value)} />
              </Field>
            </div>
          </Card>

          <Card className="p-4">
            <p className="mb-3 text-sm font-semibold">{t("bulkActions.action")}</p>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t("bulkActions.action")}>
                <Select value={action} onChange={(e) => setAction(e.target.value)}>
                  {ACTIONS.map((a) => (
                    <option key={a} value={a}>{t(`bulkActions.actions.${a}` as Parameters<typeof t>[0])}</option>
                  ))}
                </Select>
              </Field>
              {needsDays && (
                <Field label={t("userDialog.days")} required>
                  <Input type="number" min="1" value={days}
                    onChange={(e) => setDays(e.target.value)} />
                </Field>
              )}
              {needsFactor && (
                <Field label={t("bulkActions.factor")} required>
                  <Input type="number" min="0" step="any" value={factor}
                    onChange={(e) => setFactor(e.target.value)} />
                </Field>
              )}
              {needsGb && (
                <Field label={t("services.userActions.traffic.gigabytes")} required>
                  <Input type="number" min="0" step="any" value={gigabytes}
                    onChange={(e) => setGigabytes(e.target.value)} />
                </Field>
              )}
              {action === "cleanup_status" && (
                <Field label={t("usersTable.status")}>
                  <div className="flex gap-3 pt-2">
                    {["expired", "limited"].map((s) => (
                      <label key={s} className="flex items-center gap-1 text-xs">
                        <input type="checkbox" checked={statuses.includes(s)}
                          onChange={(e) => setStatuses(e.target.checked
                            ? [...statuses, s] : statuses.filter((x) => x !== s))} />
                        {t(`status.${s}` as Parameters<typeof t>[0])}
                      </label>
                    ))}
                  </div>
                </Field>
              )}
              {action === "change_service" && (
                <Field label={t("bulkActions.targetService")} required>
                  <Select value={targetServiceId} onChange={(e) => setTargetServiceId(e.target.value)}>
                    <option value="">{t("userDialog.selectService")}</option>
                    {(servicesQ.data?.services ?? []).map((s) => (
                      <option key={s.id} value={s.id}>{s.name}</option>
                    ))}
                  </Select>
                </Field>
              )}
              {action === "set_group" && (
                <Field label={t("bulkActions.targetGroup")} required>
                  <Select value={targetGroupId} onChange={(e) => setTargetGroupId(e.target.value)}>
                    <option value="">{t("groups.title")}</option>
                    {(groupsQ.data?.groups ?? []).map((g) => (
                      <option key={g.id} value={g.id}>{g.name}</option>
                    ))}
                  </Select>
                </Field>
              )}
              {(action === "add_tags" || action === "remove_tags") && (
                <Field label={t("bulkActions.targetTags")} required>
                  <Input value={targetTagsText} onChange={(e) => setTargetTagsText(e.target.value)}
                    placeholder="tag1, tag2" />
                </Field>
              )}
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <Button variant="secondary" onClick={() => openPreview(true)}
                disabled={running || previewing} loading={previewing}>
                {t("bulkActions.previewButton")}
              </Button>
              <Button onClick={() => openPreview(false)} disabled={running || previewing}>
                <Play size={14} /> {t("bulkActions.run")}
              </Button>
            </div>
          </Card>
        </div>

        <Card className="h-fit p-4">
          <p className="mb-1 flex items-center gap-2 text-sm font-semibold">
            <History size={14} /> {t("bulkActions.edit.recent")}
          </p>
          <p className="mb-3 text-xs text-content-3">{t("bulkActions.edit.recentHelp")}</p>
          {runs.length === 0
            ? <p className="text-sm text-content-3">{t("bulkActions.edit.noRuns")}</p>
            : (
              <ul className="space-y-2">
                {runs.map((run, i) => (
                  <li key={i} className="rounded-lg bg-surface-2 px-2.5 py-2 text-xs">
                    <span className="flex items-center gap-2">
                      <Badge tone={run.ok ? "ok" : "danger"}>
                        {run.ok ? t("bulkActions.edit.runOk") : t("bulkActions.edit.runFailed")}
                      </Badge>
                      <span className="font-medium">{t(`bulkActions.actions.${run.action}` as Parameters<typeof t>[0])}</span>
                      <span className="ms-auto text-content-3">{run.at}</span>
                    </span>
                    <span className="mt-1 block text-content-2">
                      {run.detail}{run.count != null ? ` — ${digits(String(run.count))}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            )}
        </Card>
      </div>

      <ConfirmDialog open={confirmOpen} onClose={() => setConfirmOpen(false)}
        danger={action === "delete_users" || action === "cleanup_status" || Boolean(preview?.all_users)}
        title={previewOnly
          ? t("bulkActions.previewTitle")
          : t(`bulkActions.actions.${action}` as Parameters<typeof t>[0])}
        body={preview
          ? (preview.count === 0
              ? t("bulkActions.previewNone")
              : t("bulkActions.previewCount", { count: digits(String(preview.count)) }))
          : t("bulkActions.confirmBody")}
        confirmLabel={previewOnly ? t("common.close") : t("bulkActions.run")}
        loading={running}
        confirmDisabled={!previewOnly && Boolean(preview?.all_users) && !confirmAll}
        onConfirm={previewOnly ? () => setConfirmOpen(false) : execute}
        extra={preview && (
          <div className="space-y-2">
            {preview.all_users && (
              <div className="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
                <p className="font-semibold">{t("bulkActions.allUsersWarning")}</p>
                {!previewOnly && (
                  <label className="mt-2 flex items-center gap-2">
                    <input type="checkbox" checked={confirmAll}
                      onChange={(e) => setConfirmAll(e.target.checked)} />
                    {t("bulkActions.confirmAll")}
                  </label>
                )}
              </div>
            )}
            {(preview.targets ?? []).length > 0 && (
              <ul className="max-h-56 space-y-1 overflow-y-auto rounded-lg bg-surface-2 px-3 py-2 text-xs" dir="ltr">
                {(preview.targets ?? []).map((u) => (
                  <li key={u.id} className="flex items-center justify-between gap-2">
                    <span className="font-mono">{u.username}</span>
                    <span className="text-content-3">{u.status}</span>
                  </li>
                ))}
              </ul>
            )}
            {preview.truncated && (
              <p className="text-xs text-content-3">
                {t("bulkActions.previewTruncated", {
                  shown: digits(String((preview.targets ?? []).length)),
                  count: digits(String(preview.count)),
                })}
              </p>
            )}
          </div>
        )} />
    </div>
  );
}
