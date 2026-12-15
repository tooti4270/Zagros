// Service usage analytics (Rebecca spec §3.8) — rendered on the
// Statistics (Usage) page, not the Services page: a service selector
// plus three chart boxes, each with its own range presets
// (24h / 7d / 30d / 90d, default 30d).
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { AreaChart } from "./charts";
import { Card, CardHeader, EmptyState, Progress, Select, Skeleton } from "./ui";
import { api } from "../lib/api";
import { formatBytes, useDigits } from "../lib/format";
import { useT } from "../lib/i18n";
import type {
  ServiceAdminTimeseries,
  ServiceAdminUsageResponse,
  ServiceListResponse,
  ServiceUsageTimeseries,
} from "../lib/types";

const RANGES = [
  { id: "24h", hours: 24 },
  { id: "7d", hours: 24 * 7 },
  { id: "30d", hours: 24 * 30 },
  { id: "90d", hours: 24 * 90 },
] as const;

type RangeId = (typeof RANGES)[number]["id"];

function rangeParams(range: RangeId): { start: string; end: string; granularity: string } {
  const hours = RANGES.find((r) => r.id === range)!.hours;
  const end = Math.floor(Date.now() / 1000);
  return {
    start: String(end - hours * 3600),
    end: String(end),
    granularity: range === "24h" ? "hour" : "day",
  };
}

function RangePicker({ value, onChange }: { value: RangeId; onChange: (r: RangeId) => void }) {
  return (
    <div className="flex gap-1">
      {RANGES.map((r) => (
        <button key={r.id} type="button"
          onClick={() => onChange(r.id)}
          className={value === r.id
            ? "rounded-lg bg-surface-3 px-2 py-1 text-[11.5px] font-medium"
            : "rounded-lg px-2 py-1 text-[11.5px] text-content-3 hover:bg-surface-2"}>
          {r.id}
        </button>
      ))}
    </div>
  );
}

export default function ServiceUsageAnalytics() {
  const t = useT();
  const digits = useDigits();
  const [serviceId, setServiceId] = useState<number | null>(null);
  const [range1, setRange1] = useState<RangeId>("30d");
  const [range2, setRange2] = useState<RangeId>("30d");
  const [range3, setRange3] = useState<RangeId>("30d");
  const [adminKey, setAdminKey] = useState<string>("unassigned");

  const servicesQ = useQuery({
    queryKey: ["zagros", "services", "summary"],
    queryFn: () => api.get<ServiceListResponse>("/zagros/services?limit=none"),
    staleTime: 30000,
  });
  const services = servicesQ.data?.services ?? [];
  const effectiveId = serviceId ?? services[0]?.id ?? null;

  const p1 = useMemo(() => rangeParams(range1), [range1]);
  const tsQ = useQuery({
    queryKey: ["zagros", "services", "analytics", "timeseries", effectiveId, range1],
    enabled: effectiveId != null,
    queryFn: () => api.get<ServiceUsageTimeseries>(
      `/zagros/services/${effectiveId}/usage/timeseries?start=${p1.start}&end=${p1.end}&granularity=${p1.granularity}`),
    staleTime: 30000,
  });

  const p3 = useMemo(() => rangeParams(range3), [range3]);
  const adminsQ = useQuery({
    queryKey: ["zagros", "services", "analytics", "admins", effectiveId, range3],
    enabled: effectiveId != null,
    queryFn: () => api.get<ServiceAdminUsageResponse>(
      `/zagros/services/${effectiveId}/usage/admins?start=${p3.start}&end=${p3.end}`),
    staleTime: 30000,
  });

  const p2 = useMemo(() => rangeParams(range2), [range2]);
  const adminTsQ = useQuery({
    queryKey: ["zagros", "services", "analytics", "admin-timeseries", effectiveId, range2, adminKey],
    enabled: effectiveId != null,
    queryFn: () => api.get<ServiceAdminTimeseries>(
      `/zagros/services/${effectiveId}/usage/admin-timeseries?admin_id=${encodeURIComponent(adminKey)}&start=${p2.start}&end=${p2.end}&granularity=${p2.granularity}`),
    staleTime: 30000,
  });

  const total1 = (tsQ.data?.points ?? []).reduce((n, p) => n + p.used_traffic, 0);
  const total2 = (adminTsQ.data?.points ?? []).reduce((n, p) => n + p.used_traffic, 0);
  const distAdmins = adminsQ.data?.admins ?? [];
  const total3 = distAdmins.reduce((n, a) => n + a.used_traffic, 0);
  const adminOptions = useMemo(() => {
    const rows = (adminsQ.data?.admins ?? []).map((a) => ({
      key: a.admin_id == null ? "unassigned" : String(a.admin_id),
      label: a.admin_id == null ? t("services.unassignedAdmin") : a.username,
    }));
    if (!rows.some((r) => r.key === "unassigned")) {
      rows.push({ key: "unassigned", label: t("services.unassignedAdmin") });
    }
    return rows;
  }, [adminsQ.data, t]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="me-auto text-[15px] font-bold">{t("services.usageAnalyticsTitle")}</h2>
        <Select className="w-56" value={effectiveId ?? ""}
          onChange={(e) => setServiceId(Number(e.target.value))}>
          {services.length === 0 && (
            <option value="">{t("services.selectServicePlaceholder")}</option>
          )}
          {services.map((s) => (
            <option key={s.id} value={s.id}>{s.name}</option>
          ))}
        </Select>
      </div>

      {effectiveId == null ? (
        <Card><EmptyState title={t("services.noServicesAvailable")} /></Card>
      ) : (
        <>
          <Card>
            <CardHeader title={t("services.usageOverTime")}
              subtitle={formatBytes(total1, digits)}
              actions={<RangePicker value={range1} onChange={setRange1} />} />
            {tsQ.isLoading ? <Skeleton className="h-40" />
              : tsQ.isError ? <EmptyState title={t("common.loadFailed")} hint={t("common.tryAgain")} />
              : <AreaChart series={[(tsQ.data?.points ?? []).map((p) => p.used_traffic)]}
                  labels={[t("services.usageSeries")]} height={140} />}
          </Card>

          <div className="grid gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader title={t("services.adminUsageTrend")}
                subtitle={t("services.adminUsageTrendHint")}
                actions={<RangePicker value={range2} onChange={setRange2} />} />
              <div className="mb-3 flex items-center gap-2">
                <Select className="w-48" value={adminKey}
                  onChange={(e) => setAdminKey(e.target.value)}>
                  {adminOptions.map((o) => (
                    <option key={o.key} value={o.key}>{o.label}</option>
                  ))}
                </Select>
                <span className="text-[12.5px] font-medium tabular-nums">
                  {formatBytes(total2, digits)}
                </span>
              </div>
              {adminTsQ.isLoading ? <Skeleton className="h-40" />
                : adminTsQ.isError ? <EmptyState title={t("common.loadFailed")} hint={t("common.tryAgain")} />
                : <AreaChart series={[(adminTsQ.data?.points ?? []).map((p) => p.used_traffic)]}
                    labels={[adminTsQ.data?.username ?? ""]} height={140} />}
            </Card>

            <Card>
              <CardHeader title={t("services.adminUsageDistribution")}
                subtitle={formatBytes(total3, digits)}
                actions={<RangePicker value={range3} onChange={setRange3} />} />
              {adminsQ.isLoading ? <Skeleton className="h-40" />
                : adminsQ.isError ? <EmptyState title={t("common.loadFailed")} hint={t("common.tryAgain")} />
                : distAdmins.length === 0 ? <EmptyState title={t("services.noAdmins")} />
                : (
                  <div className="space-y-2.5">
                    {distAdmins.map((a) => (
                      <div key={String(a.admin_id)}>
                        <div className="mb-1 flex items-center justify-between text-[12.5px]">
                          <span className="font-medium">
                            {a.admin_id == null ? t("services.unassignedAdmin") : a.username}
                          </span>
                          <span className="tabular-nums">{formatBytes(a.used_traffic, digits)}</span>
                        </div>
                        <Progress value={total3 > 0 ? (a.used_traffic / total3) * 100 : 0} />
                      </div>
                    ))}
                  </div>
                )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
