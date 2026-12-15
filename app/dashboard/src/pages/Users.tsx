// Clients — Rebecca's Users section (spec §3), Zagros house style:
// overview band (4 blocks), filter bar (search + 11 sorts + 12
// advanced filters + service/admin/label filters), the 14-column table
// with expanded rows and 14 row actions, the selection bulk bar, and
// onlines polling. All data rides /zagros/users (Block B API).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown, Copy, Eraser, Filter, Link2, ListFilter, MoreHorizontal,
  Pencil, Plus, QrCode, RefreshCcw, Search, Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "../components/feedback";
import { ConfirmDialog, RowMenu } from "../components/overlays";
import { PaginationBar } from "../components/PaginationBar";
import {
  Badge, Button, Card, EmptyState, Input, Progress, Select, Skeleton,
  StatusDot, Switch, cn,
} from "../components/ui";
import { api, ApiError } from "../lib/api";
import { copyText } from "../lib/clipboard";
import {
  formatBytes, formatDate, formatNumber, formatRelative, usagePercent,
  useDigits,
} from "../lib/format";
import { useT } from "../lib/i18n";
import { useAdminPerms } from "../lib/perms";
import type {
  ClientListResponse, ClientUser, LabelGroup, ServiceListResponse,
} from "../lib/types";
import {
  AddTrafficDialog, OnlineIpsDialog, QRCodeDialog, UserActionConfirm,
  UserDialog, UserQuickEditModal,
} from "./UserDialogs";

const SORTS = [
  "-created_at", "username", "id", "status", "service", "admin",
  "used_traffic", "remaining_traffic", "lifetime_used_traffic",
  "expire", "online", "last_connection",
] as const;

const ADVANCED = [
  "top_speed", "online", "offline", "sub_not_updated", "sub_never_updated",
  "limit", "unlimited", "finished", "expired", "limited", "disabled",
  "on_hold",
] as const;

type ColumnId = "online" | "username" | "id" | "status" | "service"
  | "group" | "tags" | "traffic" | "speed" | "remaining" | "lifetime"
  | "expire" | "admin" | "last_connection";

const COLUMNS: { id: ColumnId; key: string }[] = [
  { id: "online", key: "usersTable.online" },
  { id: "username", key: "username" },
  { id: "id", key: "usersTable.userId" },
  { id: "status", key: "usersTable.status" },
  { id: "service", key: "usersTable.service" },
  { id: "group", key: "usersTable.group" },
  { id: "tags", key: "usersTable.tags" },
  { id: "traffic", key: "usersTable.traffic" },
  { id: "speed", key: "usersTable.speed" },
  { id: "remaining", key: "usersTable.remainingTraffic" },
  { id: "lifetime", key: "usersTable.lifetimeUsage" },
  { id: "expire", key: "usersTable.expire" },
  { id: "admin", key: "usersTable.admin" },
  { id: "last_connection", key: "usersTable.lastConnection" },
];

// Secondary columns appear only on very wide screens; below that the
// table fits without horizontal scrolling (they remain in the expanded
// row / column picker data, just not painted).
const WIDE_ONLY: ColumnId[] = ["group", "tags", "speed", "lifetime"];
const colClass = (id: ColumnId) =>
  WIDE_ONLY.includes(id) ? "hidden 2xl:table-cell" : "";

const STATUS_TONES: Record<string, "ok" | "warn" | "danger" | "muted"> = {
  active: "ok", limited: "warn", expired: "danger", disabled: "muted",
  on_hold: "muted", deleted: "danger",
};
const DIST_ORDER = ["active", "expired", "limited", "on_hold", "disabled"];
const DIST_COLORS: Record<string, string> = {
  active: "var(--ok)", expired: "var(--danger)", limited: "var(--warn)",
  on_hold: "var(--info)", disabled: "var(--content-3)",
};

function loadColumnVisibility(): Record<string, boolean> {
  try {
    return JSON.parse(localStorage.getItem("zagros.users.columns") || "{}");
  } catch { return {}; }
}

export default function Users() {
  const t = useT();
  const digits = useDigits();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const perms = useAdminPerms();
  const canEdit = perms.can("users", "edit");

  const [search, setSearch] = useState("");
  const [debounced, setDebounced] = useState("");
  const [matchCase, setMatchCase] = useState(false);
  const [matchWhole, setMatchWhole] = useState(false);
  const [sort, setSort] = useState<string>("-created_at");
  const [advanced, setAdvanced] = useState<string[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [serviceFilter, setServiceFilter] = useState("");
  const [adminFilter, setAdminFilter] = useState("");
  const [groupFilter, setGroupFilter] = useState<string[]>([]);
  const [tagFilter, setTagFilter] = useState<string[]>([]);
  const [tagMatchAll, setTagMatchAll] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [columnsOpen, setColumnsOpen] = useState(false);
  const [colVis, setColVis] = useState<Record<string, boolean>>(loadColumnVisibility);
  const [autoRefresh, setAutoRefresh] = useState(0);

  const [dialogUser, setDialogUser] = useState<ClientUser | null>(null);
  const [dialogTab, setDialogTab] = useState(0);
  const [createOpen, setCreateOpen] = useState(false);
  const [quickEdit, setQuickEdit] = useState<{ user: ClientUser; field: "data_limit" | "expire" } | null>(null);
  const [trafficUser, setTrafficUser] = useState<ClientUser | null>(null);
  const [qrTarget, setQrTarget] = useState<{ username: string; links: string[]; subLink: string } | null>(null);
  const [ipsUser, setIpsUser] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "reset" | "revoke" | "delete"; user: ClientUser } | null>(null);
  const [menuFor, setMenuFor] = useState<{ user: ClientUser; anchor: HTMLElement | null } | null>(null);
  const [bulkConfirm, setBulkConfirm] = useState<"reset" | "delete" | null>(null);

  useEffect(() => {
    const id = setTimeout(() => { setDebounced(search); setPage(1); }, 300);
    return () => clearTimeout(id);
  }, [search]);
  useEffect(() => {
    try { localStorage.setItem("zagros.users.columns", JSON.stringify(colVis)); } catch { /* ignore */ }
  }, [colVis]);

  const params = useMemo(() => {
    const p = new URLSearchParams({
      offset: String((page - 1) * pageSize), limit: String(pageSize),
      sort,
    });
    if (debounced) p.set("search", debounced);
    if (matchCase) p.set("match_case", "true");
    if (matchWhole) p.set("match_whole_word", "true");
    advanced.forEach((a) => p.append("advanced_filters", a));
    if (statusFilter) p.set("status", statusFilter);
    if (serviceFilter) p.set("service_id", serviceFilter);
    if (adminFilter) p.append("admin", adminFilter);
    groupFilter.forEach((g) => p.append("group_ids", g));
    tagFilter.forEach((tag) => p.append("tags", tag));
    if (tagMatchAll) p.set("tag_match_all", "true");
    return p.toString();
  }, [page, pageSize, sort, debounced, matchCase, matchWhole, advanced,
      statusFilter, serviceFilter, adminFilter, groupFilter, tagFilter,
      tagMatchAll]);

  const listQ = useQuery({
    queryKey: ["zagros", "users", "list", params],
    queryFn: () => api.get<ClientListResponse>(`/zagros/users?${params}`),
    staleTime: 5000,
    refetchInterval: autoRefresh > 0
      ? () => (document.hidden ? false : autoRefresh * 1000)
      : false,
  });
  const onlinesQ = useQuery({
    queryKey: ["zagros", "users", "onlines"],
    queryFn: () => api.get<{ users: string[]; speeds: Record<string, { upload: number; download: number; service_id: number | null }> }>(
      "/zagros/users/onlines"),
    staleTime: 4000,
    refetchInterval: () => (document.hidden ? false : 5000),
  });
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
  const tagsQ = useQuery({
    queryKey: ["zagros", "users", "tags"],
    queryFn: () => api.get<{ tags: { name: string; user_count: number }[] }>("/zagros/users/tags"),
    staleTime: 15000,
  });
  const adminsQ = useQuery({
    queryKey: ["admins", "list"],
    queryFn: () => api.get<Array<{ username: string }>>("/admins"),
    enabled: perms.isSudo, staleTime: 30000, retry: false,
  });

  const data = listQ.data;
  const users = data?.users ?? [];
  const onlineSet = useMemo(
    () => new Set(onlinesQ.data?.users ?? []), [onlinesQ.data]);
  const speeds = onlinesQ.data?.speeds ?? {};
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["zagros", "users"] });
  };

  const visibleColumns = COLUMNS.filter((c) => colVis[c.id] !== false);
  const toggleSelect = (username: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(username)) next.delete(username); else next.add(username);
      return next;
    });
  };
  const allSelected = users.length > 0 && users.every((u) => selected.has(u.username));

  const copy = async (text: string) => {
    if (text && await copyText(text)) toast.ok(t("copied"));
  };
  const absolute = (url: string) =>
    url.startsWith("http") ? url : `${window.location.origin}${url}`;

  const doAction = async (fn: () => Promise<unknown>, okKey?: string) => {
    try {
      await fn();
      if (okKey) toast.ok(t(okKey as Parameters<typeof t>[0]));
      invalidate();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : String(e));
    }
  };

  const fanOut = async (kind: "disable" | "enable" | "reset" | "revoke" | "delete") => {
    const targets = users.filter((u) => selected.has(u.username));
    for (const u of targets) {
      try {
        if (kind === "disable") await api.put(`/zagros/users/${u.username}`, { status: "disabled" });
        else if (kind === "enable") await api.put(`/zagros/users/${u.username}`, { status: "active" });
        else if (kind === "reset") await api.post(`/zagros/users/${u.username}/reset`, {});
        else if (kind === "revoke") await api.post(`/zagros/users/${u.username}/revoke_sub`, {});
        else await api.del(`/zagros/users/${u.username}`);
      } catch { /* per-user errors surface in the refetched list */ }
    }
    setSelected(new Set());
    invalidate();
  };

  const rowActions = (user: ClientUser) => {
    const subLink = absolute(user.subscription_url);
    const items: { id: string; label: string; danger?: boolean; disabled?: boolean; run: () => void }[] = [
      { id: "copy-subscription", label: t("usersTable.copyLink"), disabled: !user.subscription_url, run: () => copy(subLink) },
      { id: "copy-configs", label: t("usersTable.copyConfigs"), disabled: user.links.length === 0, run: () => copy(user.links.join("\n")) },
      { id: "qr", label: t("usersTable.qrCode"), run: () => setQrTarget({ username: user.username, links: user.links, subLink }) },
      { id: "get-ips", label: t("usersTable.getIps"), run: () => setIpsUser(user.username) },
    ];
    if (canEdit) items.push({ id: "edit", label: t("userDialog.editUser"), run: () => { setDialogUser(user); setDialogTab(0); } });
    items.push({ id: "usage-history", label: t("usersTable.usageHistory"), run: () => { setDialogUser(user); setDialogTab(1); } });
    if (canEdit && user.status !== "disabled")
      items.push({ id: "disable", label: t("usersTable.disableUser"), run: () => doAction(() => api.put(`/zagros/users/${user.username}`, { status: "disabled" })) });
    if (canEdit && user.status === "disabled")
      items.push({ id: "enable", label: t("usersTable.enableUser"), run: () => doAction(() => api.put(`/zagros/users/${user.username}`, { status: "active" })) });
    if (canEdit) {
      items.push({ id: "reset", label: t("usersTable.resetUsage"), run: () => setConfirm({ kind: "reset", user }) });
      items.push({ id: "revoke", label: t("usersTable.revokeSub"), run: () => setConfirm({ kind: "revoke", user }) });
      if (user.data_limit) items.push({ id: "add-traffic", label: t("services.userActions.traffic.add"), run: () => setTrafficUser(user) });
      items.push({ id: "set-data-limit", label: t("usersTable.setDataLimit"), run: () => setQuickEdit({ user, field: "data_limit" }) });
      if (user.expire) items.push({
        id: "extend-expire", label: t("usersTable.add30Days"),
        run: () => doAction(() => api.put(`/zagros/users/${user.username}`, { expire: (user.expire ?? 0) + 30 * 86400 }), "usersTable.extendExpireSuccess"),
      });
      items.push({ id: "set-expiry", label: t("usersTable.setExpiry"), run: () => setQuickEdit({ user, field: "expire" }) });
      items.push({ id: "delete", label: t("deleteUser.title"), danger: true, run: () => setConfirm({ kind: "delete", user }) });
    }
    return items;
  };

  const clearFilters = () => {
    setSearch(""); setAdvanced([]); setStatusFilter("");
    setServiceFilter(""); setAdminFilter("");
    setGroupFilter([]); setTagFilter([]); setTagMatchAll(false);
    setMatchCase(false); setMatchWhole(false); setPage(1);
  };
  const activeFilterCount = advanced.length + groupFilter.length + tagFilter.length
    + (serviceFilter ? 1 : 0) + (adminFilter ? 1 : 0) + (statusFilter ? 1 : 0);

  const breakdown = data?.status_breakdown ?? {};
  const breakdownTotal = DIST_ORDER.reduce((s, k) => s + (breakdown[k] ?? 0), 0);
  const average = data && data.total > 0 ? data.usage_total / data.total : 0;

  return (
    <div className="space-y-4 animate-fade-up">
      {/* header */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="me-auto">
          <h1 className="text-xl font-bold tracking-tight">{t("usersPage.title")}</h1>
          <p className="text-xs text-content-3">{t("usersPage.subtitle")}</p>
        </div>
        <Button variant="ghost" onClick={() => navigate("/bulk-actions")}>
          <ListFilter size={15} /> {t("nav.bulkActions")}
        </Button>
        <div className="flex items-center">
          <Button variant="ghost" size="icon" aria-label={t("refresh")}
            onClick={() => listQ.refetch()}>
            <RefreshCcw size={15} className={listQ.isFetching ? "animate-spin" : ""} />
          </Button>
          <Select value={String(autoRefresh)} className="w-28"
            onChange={(e) => setAutoRefresh(parseInt(e.target.value, 10))}>
            <option value="0">{t("usersTable.autoRefreshOff")}</option>
            {[5, 10, 30, 60].map((s) => (
              <option key={s} value={s}>{digits(String(s))}s</option>
            ))}
          </Select>
        </div>
        {canEdit && (
          <Button onClick={() => setCreateOpen(true)}>
            <Plus size={15} /> {t("createUser")}
          </Button>
        )}
      </div>

      {/* overview band */}
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <button type="button" className="text-start" onClick={clearFilters}>
          <Card className="h-full p-4">
            <p className="text-xs text-content-3">{t("usersTable.total")}</p>
            <p className="mt-1 text-2xl font-bold tabular-nums">
              {digits(formatNumber(data?.total ?? 0))}
            </p>
            {data?.users_limit != null && (
              <Progress className="mt-2" value={data.users_limit
                ? Math.min(100, ((data.total ?? 0) / data.users_limit) * 100) : 0} />
            )}
          </Card>
        </button>
        <Card className="cursor-pointer p-4" onClick={() => { setAdvanced(["online"]); setPage(1); }}>
          <p className="text-xs text-content-3">{t("usersPage.liveState")}</p>
          <div className="mt-2 space-y-1.5 text-sm">
            <p className="flex items-center gap-2">
              <StatusDot tone="ok" pulse /> {t("usersTable.online")}
              <span className="ms-auto font-semibold tabular-nums">{digits(formatNumber(data?.online_total ?? 0))}</span>
            </p>
            <p className="flex items-center gap-2">
              <StatusDot tone="ok" /> {t("status.active")}
              <span className="ms-auto font-semibold tabular-nums">{digits(formatNumber(data?.active_total ?? 0))}</span>
            </p>
          </div>
        </Card>
        <Card className="hidden p-4 sm:block">
          <p className="text-xs text-content-3">{t("usersStatusBreakdown")}</p>
          <div className="mt-3 flex h-3 overflow-hidden rounded-full bg-surface-2">
            {DIST_ORDER.map((k) => breakdownTotal > 0 && (breakdown[k] ?? 0) > 0 && (
              <button key={k} type="button" title={`${t(`status.${k}` as Parameters<typeof t>[0])}: ${breakdown[k]}`}
                style={{ width: `${((breakdown[k] ?? 0) / breakdownTotal) * 100}%`, background: DIST_COLORS[k] }}
                onClick={() => { setStatusFilter(k); setPage(1); }} />
            ))}
          </div>
          <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-content-2">
            {DIST_ORDER.map((k) => (
              <span key={k} className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-sm" style={{ background: DIST_COLORS[k] }} />
                {t(`status.${k}` as Parameters<typeof t>[0])}: {digits(formatNumber(breakdown[k] ?? 0))}
              </span>
            ))}
          </div>
        </Card>
        <Card className="hidden p-4 sm:block">
          <p className="text-xs text-content-3">{t("usersTable.listUsage")}</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">
            {formatBytes(data?.usage_total ?? 0, digits)}
          </p>
          <p className="mt-1 text-xs text-content-3">
            {t("usersPage.averagePerUser")}: {formatBytes(average, digits)}
          </p>
        </Card>
      </div>

      {/* filter bar */}
      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search size={14} className="absolute start-2.5 top-1/2 -translate-y-1/2 text-content-3" />
            <Input value={search} placeholder={t("search")} className="ps-8"
              onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Button size="sm" variant={matchCase ? "primary" : "ghost"}
            onClick={() => setMatchCase((v) => !v)} title={t("users.matchCase")}>Aa</Button>
          <Button size="sm" variant={matchWhole ? "primary" : "ghost"}
            onClick={() => setMatchWhole((v) => !v)} title={t("users.matchWholeWord")}>[ ]</Button>
          <Select value={sort} className="w-44" onChange={(e) => { setSort(e.target.value); setPage(1); }}>
            {SORTS.map((s) => (
              <option key={s} value={s}>{t(`users.sort.${s.replace("-", "")}` as Parameters<typeof t>[0])}</option>
            ))}
          </Select>
          <div className="relative">
            <Button variant="ghost" onClick={() => setFiltersOpen((v) => !v)}>
              <Filter size={14} /> {t("filters.advancedButton")}
              {activeFilterCount > 0 && <Badge tone="brand">{digits(String(activeFilterCount))}</Badge>}
            </Button>
            {filtersOpen && (
              <div className="absolute end-0 z-30 mt-2 w-80 rounded-2xl border border-border bg-surface-1 p-3 shadow-xl">
                <p className="mb-2 text-xs font-semibold">{t("filters.advancedTitle")}</p>
                <div className="grid grid-cols-2 gap-1.5">
                  {ADVANCED.map((a) => (
                    <label key={a} className="flex items-center gap-2 text-xs">
                      <input type="checkbox" checked={advanced.includes(a)}
                        onChange={(e) => setAdvanced(e.target.checked
                          ? [...advanced, a] : advanced.filter((x) => x !== a))} />
                      {t(`users.advanced.${a}` as Parameters<typeof t>[0])}
                    </label>
                  ))}
                </div>
                <div className="mt-3 space-y-2">
                  <Select value={serviceFilter} onChange={(e) => { setServiceFilter(e.target.value); setPage(1); }}>
                    <option value="">{t("filters.advanced.serviceAll")}</option>
                    {(servicesQ.data?.services ?? []).map((s) => (
                      <option key={s.id} value={s.id}>{s.name}</option>
                    ))}
                  </Select>
                  {perms.isSudo && (
                    <Select value={adminFilter} onChange={(e) => { setAdminFilter(e.target.value); setPage(1); }}>
                      <option value="">{t("filters.advanced.adminAll")}</option>
                      {(adminsQ.data ?? []).map((a) => (
                        <option key={a.username} value={a.username}>{a.username}</option>
                      ))}
                    </Select>
                  )}
                  <Select value="" onChange={(e) => {
                    if (e.target.value) setGroupFilter([...new Set([...groupFilter, e.target.value])]);
                  }}>
                    <option value="">{t("users.addGroupFilter")}</option>
                    <option value="-1">{t("userDialog.noGroup")}</option>
                    {(groupsQ.data?.groups ?? []).map((g) => (
                      <option key={g.id} value={g.id}>{g.name}</option>
                    ))}
                  </Select>
                  <div className="flex flex-wrap gap-1">
                    {groupFilter.map((g) => (
                      <Badge key={g}>{g === "-1" ? t("userDialog.noGroup")
                        : (groupsQ.data?.groups ?? []).find((x) => String(x.id) === g)?.name ?? g}
                        <button className="ms-1" onClick={() => setGroupFilter(groupFilter.filter((x) => x !== g))}>×</button>
                      </Badge>
                    ))}
                  </div>
                  <Select value="" onChange={(e) => {
                    if (e.target.value) setTagFilter([...new Set([...tagFilter, e.target.value])]);
                  }}>
                    <option value="">{t("users.addTagFilter")}</option>
                    {(tagsQ.data?.tags ?? []).map((tag) => (
                      <option key={tag.name} value={tag.name}>{tag.name}</option>
                    ))}
                  </Select>
                  <div className="flex flex-wrap items-center gap-1">
                    {tagFilter.map((tag) => (
                      <Badge key={tag}>{tag}
                        <button className="ms-1" onClick={() => setTagFilter(tagFilter.filter((x) => x !== tag))}>×</button>
                      </Badge>
                    ))}
                    {tagFilter.length > 1 && (
                      <Switch checked={tagMatchAll} onChange={setTagMatchAll}
                        label={t("users.tagMatchAll")} />
                    )}
                  </div>
                </div>
                <Button size="sm" variant="ghost" className="mt-3" onClick={clearFilters}>
                  <Eraser size={13} /> {t("filters.advancedClear")}
                </Button>
              </div>
            )}
          </div>
          <div className="relative">
            <Button variant="ghost" size="icon" aria-label={t("users.columns")}
              onClick={() => setColumnsOpen((v) => !v)}>
              <ChevronDown size={14} />
            </Button>
            {columnsOpen && (
              <div className="absolute end-0 z-30 mt-2 w-52 rounded-2xl border border-border bg-surface-1 p-3 shadow-xl">
                {COLUMNS.map((c) => (
                  <label key={c.id} className="flex items-center gap-2 py-0.5 text-xs">
                    <input type="checkbox" checked={colVis[c.id] !== false}
                      onChange={(e) => setColVis({ ...colVis, [c.id]: e.target.checked })} />
                    {t(c.key as Parameters<typeof t>[0])}
                  </label>
                ))}
              </div>
            )}
          </div>
          <Select value={String(pageSize)} className="w-24"
            onChange={(e) => { setPageSize(parseInt(e.target.value, 10)); setPage(1); }}>
            {[10, 20, 50, 100].map((n) => <option key={n} value={n}>{digits(String(n))}</option>)}
          </Select>
        </div>
      </Card>

      {/* selection bulk bar */}
      {selected.size > 0 && canEdit && (
        <Card className="flex flex-wrap items-center gap-2 p-3">
          <Badge tone="brand">{digits(String(selected.size))}</Badge>
          <Button size="sm" variant="ghost" onClick={() => fanOut("disable")}>{t("usersTable.disableUser")}</Button>
          <Button size="sm" variant="ghost" onClick={() => fanOut("enable")}>{t("usersTable.enableUser")}</Button>
          <Button size="sm" variant="ghost" onClick={() => setBulkConfirm("reset")}>{t("usersTable.resetUsage")}</Button>
          <Button size="sm" variant="ghost" onClick={() => fanOut("revoke")}>{t("usersTable.revokeSub")}</Button>
          <Button size="sm" variant="ghost" className="text-danger" onClick={() => setBulkConfirm("delete")}>{t("delete")}</Button>
          <Button size="sm" variant="ghost" className="ms-auto" onClick={() => setSelected(new Set())}>
            {t("cancel")}
          </Button>
        </Card>
      )}

      {/* table (desktop) / cards (phone) */}
      <Card className="overflow-hidden">
        {listQ.isLoading ? (
          <div className="space-y-2 p-4"><Skeleton className="h-8" /><Skeleton className="h-8" /><Skeleton className="h-8" /></div>
        ) : users.length === 0 ? (
          <EmptyState title={t("usersTable.noUserMatched")} />
        ) : (
          <>
          {/* phone: one card per user — no sideways scrolling, every
              action reachable; tap expands the full action set */}
          <div className="space-y-3 md:hidden">
            {users.map((user) => {
              const online = onlineSet.has(user.username);
              const pct = usagePercent(user);
              const isExpanded = expanded === user.username;
              const actions = rowActions(user);
              const inline = actions.filter((a) =>
                ["copy-subscription", "copy-configs", "qr", "edit", "delete"].includes(a.id));
              return (
                <div key={user.username}
                  className={cn("rounded-xl border border-border bg-surface-2/40 p-3",
                    isExpanded && "bg-surface-2/70")}
                  onClick={() => setExpanded(isExpanded ? null : user.username)}>
                  <div className="flex items-center gap-2">
                    <span onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={selected.has(user.username)}
                        onChange={() => toggleSelect(user.username)} />
                    </span>
                    <StatusDot tone={online ? "ok" : "muted"} pulse={online} />
                    <span className="min-w-0 flex-1 truncate font-medium">{user.username}</span>
                    <Badge tone={STATUS_TONES[user.status]} dot>{t(`status.${user.status}`)}</Badge>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-xs text-content-2">
                    <span className="truncate">{t("usersTable.service")}: {user.service_name ?? "—"}</span>
                    <span>{t("usersTable.expire")}: {user.expire ? formatDate(user.expire, digits) : "—"}</span>
                    <span>{t("usersTable.remainingTraffic")}: {user.data_limit ? formatBytes(user.remaining_traffic, digits) : t("unlimited")}</span>
                    <span>{t("usersTable.admin")}: {user.admin_username ?? "—"}</span>
                  </div>
                  <div className="mt-2">
                    <span className="text-xs tabular-nums">
                      {formatBytes(user.used_traffic, digits)}
                      {user.data_limit ? ` / ${formatBytes(user.data_limit, digits)}` : ""}
                    </span>
                    <Progress value={pct} tone={pct >= 100 ? "danger" : pct >= 80 ? "warn" : "brand"} />
                  </div>
                  <div className="mt-2 flex items-center gap-0.5"
                    onClick={(e) => e.stopPropagation()}>
                    {inline.map((a) => (
                      <Button key={a.id} size="icon" variant="ghost" disabled={a.disabled}
                        className={a.danger ? "text-danger" : ""}
                        aria-label={a.label} title={a.label} onClick={a.run}>
                        {a.id === "copy-subscription" && <Link2 size={15} />}
                        {a.id === "copy-configs" && <Copy size={15} />}
                        {a.id === "qr" && <QrCode size={15} />}
                        {a.id === "edit" && <Pencil size={15} />}
                        {a.id === "delete" && <Trash2 size={15} />}
                      </Button>
                    ))}
                    <Button size="icon" variant="ghost" aria-label="…"
                      onClick={(e) => {
                        setMenuFor({ user, anchor: e.currentTarget as HTMLElement });
                      }}>
                      <MoreHorizontal size={15} />
                    </Button>
                  </div>
                  {isExpanded && (
                    <div className="mt-2 flex flex-wrap gap-2 border-t border-border pt-2"
                      onClick={(e) => e.stopPropagation()}>
                      {actions.map((a) => (
                        <Button key={a.id} size="sm" variant="ghost"
                          className={a.danger ? "text-danger" : ""} disabled={a.disabled}
                          onClick={a.run}>{a.label}</Button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <div className="hidden overflow-x-auto md:block">
          <table className="w-full min-w-[980px] text-sm">
            <thead>
              <tr className="border-b border-border text-start text-[11px] uppercase tracking-wide text-content-3">
                <th className="px-2 py-2.5">
                  <input type="checkbox" checked={allSelected}
                    onChange={(e) => setSelected(e.target.checked
                      ? new Set(users.map((u) => u.username)) : new Set())} />
                </th>
                {visibleColumns.map((c) => (
                  <th key={c.id} className={cn("whitespace-nowrap px-2 py-2.5 font-semibold", colClass(c.id))}>{t(c.key as Parameters<typeof t>[0])}</th>
                ))}
                <th className="sticky end-0 z-10 bg-surface-1 px-2 py-2.5 shadow-[inset_1px_0_0_var(--border)]" />
              </tr>
            </thead>
            <tbody>
              {users.map((user) => {
                const online = onlineSet.has(user.username);
                const pct = usagePercent(user);
                const isExpanded = expanded === user.username;
                const actions = rowActions(user);
                const inline = pageSize <= 20
                  ? actions.filter((a) => ["copy-subscription", "copy-configs", "qr", "edit", "delete"].includes(a.id))
                  : [];
                return [
                  <tr key={user.username}
                    className={cn("group cursor-pointer border-b border-border/60 hover:bg-surface-2/60",
                      isExpanded && "bg-surface-2/60")}
                    onClick={() => setExpanded(isExpanded ? null : user.username)}>
                    <td className="px-2 py-2" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" checked={selected.has(user.username)}
                        onChange={() => toggleSelect(user.username)} />
                    </td>
                    {visibleColumns.map((c) => (
                      <td key={c.id} className={cn("max-w-40 whitespace-nowrap px-2 py-2", colClass(c.id))}>
                        {c.id === "online" && (
                          <span className="flex items-center gap-1.5">
                            <StatusDot tone={online ? "ok" : "muted"} pulse={online} />
                            {online && speeds[user.username] && (
                              <span className="text-[10px] tabular-nums text-content-3">
                                ↓{formatBytes(speeds[user.username].download, digits)}/s
                                ↑{formatBytes(speeds[user.username].upload, digits)}/s
                              </span>
                            )}
                          </span>
                        )}
                        {c.id === "username" && <span className="block max-w-36 truncate font-medium">{user.username}</span>}
                        {c.id === "id" && <span className="tabular-nums text-content-3">{digits(String(user.id))}</span>}
                        {c.id === "status" && <Badge tone={STATUS_TONES[user.status]} dot>{t(`status.${user.status}`)}</Badge>}
                        {c.id === "service" && <span className="text-content-2">{user.service_name ?? "—"}</span>}
                        {c.id === "group" && <span className="text-content-2">{user.group?.name ?? "—"}</span>}
                        {c.id === "tags" && (
                          <span className="flex flex-wrap gap-1">
                            {user.tags.map((tag) => <Badge key={tag}>{tag}</Badge>)}
                          </span>
                        )}
                        {c.id === "traffic" && (
                          <span className="block min-w-20">
                            <span className="tabular-nums">{formatBytes(user.used_traffic, digits)}</span>
                            <Progress value={pct} tone={pct >= 100 ? "danger" : pct >= 80 ? "warn" : "brand"} />
                          </span>
                        )}
                        {c.id === "speed" && (
                          <span className="tabular-nums text-content-2">
                            {user.speed_limit_kbps
                              ? `${digits(formatNumber(user.speed_limit_kbps / 1000))} Mbps` : "—"}
                          </span>
                        )}
                        {c.id === "remaining" && (
                          <span className="tabular-nums text-content-2">
                            {user.data_limit ? formatBytes(user.remaining_traffic, digits) : t("unlimited")}
                          </span>
                        )}
                        {c.id === "lifetime" && <span className="tabular-nums text-content-2">{formatBytes(user.lifetime_used_traffic, digits)}</span>}
                        {c.id === "expire" && (
                          <span className="text-content-2">{user.expire ? formatDate(user.expire, digits) : "—"}</span>
                        )}
                        {c.id === "admin" && <span className="text-content-2">{user.admin_username ?? "—"}</span>}
                        {c.id === "last_connection" && (
                          <span className="text-content-2">{user.online_at ? formatRelative(user.online_at, digits) : "—"}</span>
                        )}
                      </td>
                    ))}
                    <td className={cn("sticky end-0 z-10 bg-surface-1 px-2 py-2 shadow-[inset_1px_0_0_var(--border)] group-hover:bg-surface-2",
                        isExpanded && "bg-surface-2")}
                      onClick={(e) => e.stopPropagation()}>
                      <span className="flex items-center gap-0.5">
                        {inline.map((a) => (
                          <Button key={a.id} size="icon" variant="ghost" disabled={a.disabled}
                            className={a.danger ? "text-danger" : ""}
                            aria-label={a.label} title={a.label} onClick={a.run}>
                            {a.id === "copy-subscription" && <Link2 size={14} />}
                            {a.id === "copy-configs" && <Copy size={14} />}
                            {a.id === "qr" && <QrCode size={14} />}
                            {a.id === "edit" && <Pencil size={14} />}
                            {a.id === "delete" && <Trash2 size={14} />}
                          </Button>
                        ))}
                        <Button size="icon" variant="ghost" aria-label="…"
                          onClick={(e) => {
                            setMenuFor({ user, anchor: e.currentTarget as HTMLElement });
                          }}>
                          <MoreHorizontal size={14} />
                        </Button>
                      </span>
                    </td>
                  </tr>,
                  isExpanded && (
                    <tr key={`${user.username}-x`} className="border-b border-border bg-surface-2/40">
                      <td colSpan={visibleColumns.length + 2} className="px-4 py-3">
                        <div className="flex flex-wrap gap-2">
                          {actions.filter((a) => ["disable", "enable", "revoke", "reset", "get-ips"].includes(a.id)).map((a) => (
                            <Button key={a.id} size="sm" variant="ghost" onClick={a.run}>{a.label}</Button>
                          ))}
                          <span className="mx-1 w-px bg-border" />
                          {actions.filter((a) => !["disable", "enable", "revoke", "reset", "get-ips"].includes(a.id)).map((a) => (
                            <Button key={a.id} size="sm" variant="ghost"
                              className={a.danger ? "text-danger" : ""} disabled={a.disabled}
                              onClick={a.run}>{a.label}</Button>
                          ))}
                        </div>
                        <div className="mt-3 grid gap-2 text-xs text-content-2 sm:grid-cols-3 lg:grid-cols-4">
                          <span>{t("usersTable.admin")}: {user.admin_username ?? "—"}</span>
                          <span>{t("usersTable.lastConnection")}: {user.online_at ? formatDate(user.online_at, digits) : "—"}</span>
                          <span>{t("userDialog.telegramId")}: {user.telegram_id ?? "—"}</span>
                          <span>{t("userDialog.contactNumber")}: {user.contact_number ?? "—"}</span>
                          <span>{t("usersTable.speed")}: {user.speed_limit_kbps ? `${user.speed_limit_kbps} Kbps` : "—"}</span>
                          <span>{t("userDialog.ipLimitLabel")}: {user.ip_limit || "—"}</span>
                          <span>{t("userDialog.deviceLimit")}: {user.device_limit || "—"}</span>
                          <span>{t("userDialog.note")}: {user.note ?? "—"}</span>
                        </div>
                      </td>
                    </tr>
                  ),
                ];
              })}
            </tbody>
          </table>
          </div>
          </>
        )}
        <PaginationBar page={page} pageSize={pageSize} total={data?.total ?? 0} onChange={setPage} />
      </Card>

      {/* row action menu */}
      {menuFor && (
        <RowMenu open anchor={menuFor.anchor} onClose={() => setMenuFor(null)}>
          <div className="py-1">
            {rowActions(menuFor.user).map((a) => (
              <button key={a.id} disabled={a.disabled}
                className={cn("flex w-full items-center gap-2 px-3 py-1.5 text-start text-[13px] hover:bg-surface-2 disabled:opacity-40",
                  a.danger && "text-danger")}
                onClick={() => { setMenuFor(null); a.run(); }}>
                {a.label}
              </button>
            ))}
          </div>
        </RowMenu>
      )}

      {/* dialogs */}
      <UserDialog open={createOpen} user={null} onClose={() => setCreateOpen(false)}
        onSaved={(created) => {
          invalidate();
          // Rebecca parity: creating a user lands on its delivery QR/link,
          // not back on the list to hunt for the row.
          if (created) setQrTarget({
            username: created.username,
            links: created.links ?? [],
            subLink: created.subscription_url ? absolute(created.subscription_url) : "",
          });
        }} />
      {dialogUser && (
        <UserDialog open user={dialogUser} initialTab={dialogTab}
          onClose={() => setDialogUser(null)} onSaved={invalidate} />
      )}
      <UserQuickEditModal target={quickEdit} onClose={() => setQuickEdit(null)} onSaved={invalidate} />
      <AddTrafficDialog user={trafficUser} onClose={() => setTrafficUser(null)} onSaved={invalidate} />
      <QRCodeDialog target={qrTarget} onClose={() => setQrTarget(null)} />
      <OnlineIpsDialog username={ipsUser} onClose={() => setIpsUser(null)} />
      {confirm && (
        <UserActionConfirm kind={confirm.kind} user={confirm.user}
          onClose={() => setConfirm(null)} onDone={invalidate} />
      )}
      <ConfirmDialog open={bulkConfirm === "reset"} onClose={() => setBulkConfirm(null)}
        title={t("usersTable.bulkResetPrompt")} body={t("usersTable.bulkActionCount", { count: selected.size })}
        confirmLabel={t("reset")}
        onConfirm={async () => { await fanOut("reset"); setBulkConfirm(null); }} />
      <ConfirmDialog open={bulkConfirm === "delete"} onClose={() => setBulkConfirm(null)}
        danger title={t("usersTable.bulkDeletePrompt")} body={t("usersTable.bulkActionCount", { count: selected.size })}
        confirmLabel={t("delete")}
        onConfirm={async () => { await fanOut("delete"); setBulkConfirm(null); }} />
    </div>
  );
}
