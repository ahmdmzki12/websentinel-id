import React, { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ArrowRight, ArrowUpRight } from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  CostPoint,
  DashboardOverview,
  DomainRow,
  EntityRow,
  FindingEvent,
  SourcePerfRow,
  TrendPoint,
} from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  ScoreMeter,
  SegmentedControl,
  StatusDot,
} from "@/components/ui/primitives";
import {
  categoryLabel,
  cn,
  formatNumberId,
  formatPercentId,
  formatRelativeId,
  statusLabel,
  statusTone,
} from "@/lib/utils";

const BAR_COLORS = [
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
];

export function DashboardPage() {
  const [events, setEvents] = useState<FindingEvent[]>([]);
  const [sseState, setSseState] = useState<"connecting" | "live" | "reconnecting">("connecting");
  const [rangeDays, setRangeDays] = useState<"7" | "14">("14");
  const [chartTab, setChartTab] = useState<"findings" | "llm">("findings");
  const [distMode, setDistMode] = useState<"category" | "source">("category");

  const overviewQ = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<DashboardOverview>("/api/stats/overview"),
    refetchInterval: 30_000,
  });

  const trendsQ = useQuery({
    queryKey: ["trends"],
    queryFn: () => apiFetch<TrendPoint[]>("/api/stats/trends"),
  });

  const sourcesQ = useQuery({
    queryKey: ["sources-stats"],
    queryFn: () => apiFetch<SourcePerfRow[]>("/api/stats/sources"),
  });

  const costsQ = useQuery({
    queryKey: ["costs-stats"],
    queryFn: () => apiFetch<CostPoint[]>("/api/stats/costs"),
  });

  const entitiesQ = useQuery({
    queryKey: ["top-entities"],
    queryFn: () => apiFetch<EntityRow[]>("/api/entities?min_domains=1&limit=6"),
  });

  const priorityQ = useQuery({
    queryKey: ["dashboard-priority-domains"],
    queryFn: async () => {
      const pending = await apiFetch<{ items: DomainRow[] }>(
        "/api/domains?status=pending_review&limit=7",
      );
      if (pending.items.length > 0) {
        return { mode: "pending" as const, items: pending.items };
      }
      const recent = await apiFetch<{ items: DomainRow[] }>("/api/domains?limit=7");
      return { mode: "recent" as const, items: recent.items };
    },
    refetchInterval: 30_000,
  });

  useEffect(() => {
    const es = new EventSource("/api/events", { withCredentials: true });
    const handleEvent = (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as FindingEvent;
        setEvents((prev) => {
          if (prev.some((x) => x.id === parsed.id)) return prev;
          return [parsed, ...prev].slice(0, 20);
        });
      } catch {
        // ignore keepalive
      }
    };

    es.onopen = () => setSseState("live");
    es.onerror = () => setSseState("reconnecting");
    for (const type of [
      "finding.created",
      "domain.status_changed",
      "report.status_changed",
      "source.health",
      "crawler.discovery",
      "crawler.analyze",
      "crawler.cloaking",
    ]) {
      es.addEventListener(type, handleEvent);
    }
    return () => es.close();
  }, []);

  const daysNum = rangeDays === "7" ? 7 : 14;

  const slicedTrends = useMemo(() => {
    const raw = trendsQ.data ?? [];
    if (raw.length === 0) return [];
    const byDay = new Map(raw.map((r) => [r.day, r]));
    const anchor = new Date(`${raw[raw.length - 1].day}T00:00:00Z`);
    const filled: Array<TrendPoint & { shortDay: string; total: number }> = [];
    for (let i = daysNum - 1; i >= 0; i--) {
      const d = new Date(anchor);
      d.setUTCDate(anchor.getUTCDate() - i);
      const isoDay = d.toISOString().slice(0, 10);
      const pt: TrendPoint = byDay.get(isoDay) ?? {
        day: isoDay,
        online_gambling: 0,
        phishing: 0,
        online_scam: 0,
        other: 0,
      };
      filled.push({
        ...pt,
        shortDay: isoDay.slice(5),
        total: pt.online_gambling + pt.phishing + pt.online_scam + pt.other,
      });
    }
    return filled;
  }, [trendsQ.data, daysNum]);

  const slicedCosts = useMemo(() => {
    const raw = costsQ.data ?? [];
    if (raw.length === 0) return [];
    const byDay = new Map(raw.map((r) => [r.day, r]));
    const anchor = new Date(`${raw[raw.length - 1].day}T00:00:00Z`);
    const filled: Array<CostPoint & { shortDay: string }> = [];
    for (let i = daysNum - 1; i >= 0; i--) {
      const d = new Date(anchor);
      d.setUTCDate(anchor.getUTCDate() - i);
      const isoDay = d.toISOString().slice(0, 10);
      const pt: CostPoint = byDay.get(isoDay) ?? {
        day: isoDay,
        analyses_total: 0,
        llm_used_count: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: 0,
      };
      filled.push({ ...pt, shortDay: isoDay.slice(5) });
    }
    return filled;
  }, [costsQ.data, daysNum]);

  const distributionRows = useMemo(() => {
    if (distMode === "category") {
      const sums = { online_gambling: 0, phishing: 0, online_scam: 0, other: 0 };
      for (const t of slicedTrends) {
        sums.online_gambling += t.online_gambling;
        sums.phishing += t.phishing;
        sums.online_scam += t.online_scam;
        sums.other += t.other;
      }
      return [
        { name: "Diduga judi daring", value: sums.online_gambling, color: "var(--chart-1)" },
        { name: "Diduga phishing", value: sums.phishing, color: "var(--chart-2)" },
        { name: "Diduga penipuan", value: sums.online_scam, color: "var(--chart-3)" },
        { name: "Lainnya", value: sums.other, color: "var(--chart-4)" },
      ]
        .filter((d) => d.value > 0)
        .sort((a, b) => b.value - a.value);
    }

    return (sourcesQ.data ?? [])
      .filter((s) => s.candidates_seen > 0)
      .sort((a, b) => b.candidates_seen - a.candidates_seen)
      .slice(0, 6)
      .map((s, idx) => ({
        name: s.name,
        value: s.candidates_seen,
        color: BAR_COLORS[idx % BAR_COLORS.length],
      }));
  }, [distMode, slicedTrends, sourcesQ.data]);

  const distTotal = useMemo(
    () => distributionRows.reduce((acc, item) => acc + item.value, 0),
    [distributionRows],
  );

  if (overviewQ.isLoading) {
    return (
      <div className="space-y-6">
        <div className="space-y-3 pb-6 border-b border-line">
          <div className="h-3 w-40 rounded skeleton-bar" />
          <div className="h-14 w-28 rounded skeleton-bar" />
          <div className="h-4 w-80 rounded skeleton-bar" />
        </div>
        <DataStateBox
          state="loading"
          title="Memuat ringkasan meja investigasi..."
          message="Mengambil metrik antrean tinjauan, tren harian, dan kesehatan pipeline."
        />
      </div>
    );
  }

  if (overviewQ.isError || !overviewQ.data) {
    return (
      <DataStateBox
        state="error"
        title="Data tidak dapat dimuat"
        message={
          overviewQ.error instanceof Error
            ? overviewQ.error.message
            : "Periksa koneksi ke server API, lalu coba lagi."
        }
        action={
          <Button variant="outline" onClick={() => overviewQ.refetch()}>
            Coba lagi
          </Button>
        }
      />
    );
  }

  const ov = overviewQ.data;
  const totalSources = (sourcesQ.data ?? []).length;
  const healthySources = (sourcesQ.data ?? []).filter(
    (s) => s.is_enabled && s.consecutive_failures === 0,
  ).length;
  const degradedSources = (sourcesQ.data ?? []).filter(
    (s) => !s.is_enabled || s.consecutive_failures > 0,
  );

  const totalTrendFindings = slicedTrends.reduce((a, b) => a + b.total, 0);
  const totalAnalysesRange = slicedCosts.reduce((a, b) => a + b.analyses_total, 0);
  const totalLlmCostRange = slicedCosts.reduce((a, b) => a + b.cost_usd, 0);

  return (
    <div className="space-y-8">
      {/* 1. Editorial Briefing Hero — One dominant focal metric, one primary action */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="space-y-3 min-w-0">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
            <span className="eyebrow">MEJA INVESTIGASI</span>
            <StatusDot
              tone={sseState === "live" ? "clear" : "suspected"}
              pulse={sseState === "live"}
              label={sseState === "live" ? "Stream SSE aktif" : "Menyambung SSE..."}
            />
            <StatusDot
              tone={degradedSources.length === 0 && ov.dlq_open_count === 0 ? "clear" : "suspected"}
              label={`${formatNumberId(healthySources)}/${formatNumberId(totalSources)} sumber sehat`}
            />
          </div>

          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
            <span
              className={cn(
                "text-[48px] sm:text-[60px] leading-none font-semibold tracking-[-0.035em] font-mono tabular-nums",
                ov.pending_review > 0 ? "text-ink" : "text-v-clear",
              )}
            >
              {formatNumberId(ov.pending_review)}
            </span>
            <div className="space-y-0.5">
              <h1 className="text-[18px] sm:text-[20px] font-medium tracking-[-0.015em] text-ink">
                {ov.pending_review > 0
                  ? "domain menunggu verifikasi analis"
                  : "Antrean tinjauan bersih"}
              </h1>
              <p className="text-[13px] text-ink-2">
                {formatNumberId(ov.total_domains)} domain terpantau di{" "}
                {formatNumberId(ov.total_clusters)} klaster aktif
                {ov.confirmed > 0
                  ? ` · ${formatNumberId(ov.confirmed)} terkonfirmasi siap dikemas ke laporan`
                  : ""}
                {(ov.cloaked_count ?? 0) > 0 && (
                  <>
                    {" · "}
                    <Link
                      to="/domains?cloaked=true"
                      className="text-v-suspected font-medium hover:underline"
                    >
                      {formatNumberId(ov.cloaked_count ?? 0)} cloaking
                    </Link>
                  </>
                )}
                {(ov.institutional_count ?? 0) > 0 && (
                  <>
                    {" · "}
                    <Link
                      to="/domains?institutional=true"
                      className="text-brand font-medium hover:underline"
                    >
                      {formatNumberId(ov.institutional_count ?? 0)} institusi teretas
                    </Link>
                  </>
                )}
                .
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <SegmentedControl
            value={rangeDays}
            onChange={setRangeDays}
            ariaLabel="Rentang waktu grafik"
            options={[
              { value: "7", label: "7 hari" },
              { value: "14", label: "14 hari" },
            ]}
          />
          {ov.confirmed > 0 && (
            <Button variant="secondary" asChild>
              <Link to="/reports">Paket laporan ({formatNumberId(ov.confirmed)})</Link>
            </Button>
          )}
          <Button variant="default" asChild>
            <Link to={ov.pending_review > 0 ? "/review-queue" : "/domains"}>
              <span>{ov.pending_review > 0 ? "Mulai tinjauan" : "Buka direktori"}</span>
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
            </Link>
          </Button>
        </div>
      </section>

      {/* 2. Hairline Secondary Stat Strip (replaces 4 repetitive KPI cards) */}
      <section
        aria-label="Ringkasan metrik sekunder"
        className="grid grid-cols-2 lg:grid-cols-4 border-y border-line divide-y lg:divide-y-0 sm:divide-x divide-line"
      >
        <div className="py-4 sm:pr-5">
          <p className="text-xs text-ink-3">Temuan baru (24 jam)</p>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="font-mono text-2xl font-semibold tabular-nums text-ink">
              {formatNumberId(ov.new_24h)}
            </span>
            <span className="font-mono text-xs text-ink-2">
              {formatNumberId(totalTrendFindings)} / {rangeDays}h
            </span>
          </div>
        </div>

        <div className="py-4 sm:px-5">
          <p className="text-xs text-ink-3">Terkonfirmasi analis</p>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="font-mono text-2xl font-semibold tabular-nums text-ink">
              {formatNumberId(ov.confirmed)}
            </span>
            <span className="font-mono text-xs text-v-clear">
              {ov.reviewer_precision !== null
                ? `presisi ${formatPercentId(ov.reviewer_precision)}`
                : `${formatNumberId(ov.confirmed_reviews)} ACC`}
            </span>
          </div>
        </div>

        <div className="py-4 lg:px-5">
          <p className="text-xs text-ink-3">Dilaporkan ke kanal</p>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="font-mono text-2xl font-semibold tabular-nums text-ink">
              {formatNumberId(ov.reported)}
            </span>
            <span className="font-mono text-xs text-ink-2">
              {ov.reported_down_rate !== null
                ? `${formatPercentId(ov.reported_down_rate)} tidak aktif`
                : `${formatNumberId(ov.resolved)} selesai`}
            </span>
          </div>
        </div>

        <div className="py-4 sm:pl-5">
          <p className="text-xs text-ink-3">Hemat prefilter LLM</p>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="font-mono text-2xl font-semibold tabular-nums text-ink">
              {formatPercentId(ov.llm_avoided_rate)}
            </span>
            <span className="font-mono text-xs text-ink-2">
              ${totalLlmCostRange.toFixed(4)} / {formatNumberId(totalAnalysesRange)}
            </span>
          </div>
        </div>
      </section>

      {/* 3. Asymmetric 8/4 Analytics Row — Crisp LineChart + Ranked Horizontal Distribution */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 surface-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="eyebrow">
                {chartTab === "findings" ? "TREN KANDIDAT HARIAN" : "EVALUASI & EFISIENSI LLM"}
              </p>
              <p className="text-[13px] text-ink-2 mt-0.5">
                {chartTab === "findings"
                  ? `${formatNumberId(totalTrendFindings)} temuan dalam ${rangeDays} hari terakhir`
                  : `${formatNumberId(totalAnalysesRange)} total analisis · biaya $${totalLlmCostRange.toFixed(4)}`}
              </p>
            </div>
            <SegmentedControl
              value={chartTab}
              onChange={setChartTab}
              size="sm"
              ariaLabel="Pilih grafik analitik"
              options={[
                { value: "findings", label: "Temuan" },
                { value: "llm", label: "Analisis & LLM" },
              ]}
            />
          </div>

          {chartTab === "findings" ? (
            slicedTrends.length === 0 ? (
              <div className="surface-subtle p-6 text-[13px] text-ink-2">
                Belum ada deret tren harian pada rentang ini.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-4 text-xs text-ink-2">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 rounded bg-v-info" />
                    Judi daring
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 rounded bg-v-clear" />
                    Phishing
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 rounded bg-v-suspected" />
                    Penipuan
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 rounded bg-v-violet" />
                    Lainnya
                  </span>
                </div>
                <div className="h-[240px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={slicedTrends} margin={{ top: 8, right: 12, left: -22, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
                      <XAxis
                        dataKey="shortDay"
                        tick={{ fontSize: 11, fill: "var(--ink-3)" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fontSize: 11, fill: "var(--ink-3)" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "var(--panel)",
                          borderColor: "var(--line-strong)",
                          borderRadius: "6px",
                          fontSize: "12px",
                          color: "var(--ink)",
                          boxShadow: "var(--popover-shadow)",
                        }}
                      />
                      <Line
                        type="monotone"
                        dataKey="online_gambling"
                        name="Judi daring"
                        stroke="var(--chart-1)"
                        strokeWidth={1.75}
                        dot={false}
                        activeDot={{ r: 3.5 }}
                      />
                      <Line
                        type="monotone"
                        dataKey="phishing"
                        name="Phishing"
                        stroke="var(--chart-2)"
                        strokeWidth={1.5}
                        dot={false}
                        activeDot={{ r: 3.5 }}
                      />
                      <Line
                        type="monotone"
                        dataKey="online_scam"
                        name="Penipuan"
                        stroke="var(--chart-3)"
                        strokeWidth={1.5}
                        dot={false}
                        activeDot={{ r: 3.5 }}
                      />
                      <Line
                        type="monotone"
                        dataKey="other"
                        name="Lainnya"
                        stroke="var(--chart-4)"
                        strokeWidth={1.5}
                        dot={false}
                        activeDot={{ r: 3.5 }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </>
            )
          ) : slicedCosts.length === 0 ? (
            <div className="surface-subtle p-6 text-[13px] text-ink-2">
              Belum ada riwayat evaluasi analisis pada rentang ini.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-4 text-xs text-ink-2">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 rounded bg-v-info" />
                  Total analisis
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 rounded bg-v-clear" />
                  Panggilan LLM
                </span>
              </div>
              <div className="h-[240px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={slicedCosts} margin={{ top: 8, right: 12, left: -22, bottom: 0 }}>
                    <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
                    <XAxis
                      dataKey="shortDay"
                      tick={{ fontSize: 11, fill: "var(--ink-3)" }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fontSize: 11, fill: "var(--ink-3)" }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--panel)",
                        borderColor: "var(--line-strong)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "var(--ink)",
                        boxShadow: "var(--popover-shadow)",
                      }}
                    />
                    <Line
                      type="monotone"
                      dataKey="analyses_total"
                      name="Total analisis"
                      stroke="var(--chart-1)"
                      strokeWidth={1.75}
                      dot={false}
                      activeDot={{ r: 3.5 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="llm_used_count"
                      name="Panggilan LLM"
                      stroke="var(--chart-2)"
                      strokeWidth={1.5}
                      dot={false}
                      activeDot={{ r: 3.5 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </>
          )}
        </div>

        {/* Ranked Distribution Bars (replaces imprecise donut chart) */}
        <div className="xl:col-span-4 surface-panel p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="eyebrow">DISTRIBUSI</p>
              <p className="font-mono text-xs text-ink-3 mt-0.5">
                Total {formatNumberId(distTotal)} entri
              </p>
            </div>
            <SegmentedControl
              value={distMode}
              onChange={setDistMode}
              size="sm"
              ariaLabel="Mode distribusi"
              options={[
                { value: "category", label: "Kategori" },
                { value: "source", label: "Sumber" },
              ]}
            />
          </div>

          {distributionRows.length === 0 ? (
            <p className="text-[13px] text-ink-2 py-4">Belum ada data pada rentang ini.</p>
          ) : (
            <ul className="space-y-3.5 pt-1">
              {distributionRows.map((item) => {
                const pct = distTotal > 0 ? (item.value / distTotal) * 100 : 0;
                return (
                  <li key={item.name} className="space-y-1.5">
                    <div className="flex items-baseline justify-between gap-2 text-xs">
                      <span className="text-ink truncate">{item.name}</span>
                      <span className="font-mono text-ink-2 tabular-nums shrink-0">
                        {formatNumberId(item.value)}{" "}
                        <span className="text-ink-3">({pct.toFixed(0)}%)</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-panel-raised overflow-hidden">
                      <div
                        className="h-full rounded-full transition-[width] duration-200"
                        style={{ width: `${Math.max(pct, 2)}%`, backgroundColor: item.color }}
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>

      {/* 4. Asymmetric 7/5 Operational Row — Priority Queue + Live Activity Stream */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 space-y-3">
          <div className="flex items-baseline justify-between gap-3">
            <div>
              <p className="eyebrow">
                {priorityQ.data?.mode === "pending"
                  ? "ANTREAN PRIORITAS TERTINGGI"
                  : "KANDIDAT TERBARU"}
              </p>
            </div>
            <Link
              to={priorityQ.data?.mode === "pending" ? "/review-queue" : "/domains"}
              className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
            >
              <span>Lihat semua</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="surface-panel overflow-hidden">
            {priorityQ.isLoading ? (
              <div className="p-4 space-y-2.5">
                <div className="h-8 rounded skeleton-bar" />
                <div className="h-8 rounded skeleton-bar" />
                <div className="h-8 rounded skeleton-bar" />
              </div>
            ) : !priorityQ.data || priorityQ.data.items.length === 0 ? (
              <p className="p-5 text-[13px] text-ink-2">
                Belum ada domain tercatat. Gunakan tombol Ajukan URL atau jalankan sumber discovery.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px] border-collapse table-fixed">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-[11.5px] text-ink-3">
                      <th className="py-2.5 pl-4 pr-2 font-medium w-[34%]">Domain</th>
                      <th className="py-2.5 px-2 font-medium w-[24%]">Kategori</th>
                      <th className="py-2.5 px-2 font-medium w-[17%]">Skor</th>
                      {priorityQ.data.mode !== "pending" && (
                        <th className="py-2.5 px-2 font-medium w-[15%]">Status</th>
                      )}
                      <th className="py-2.5 pl-2 pr-4 font-medium text-right w-[18%]">
                        Terdeteksi
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {priorityQ.data.items.map((dom) => (
                      <tr
                        key={dom.id}
                        className="h-10 hover:bg-panel-raised/60 transition-colors"
                      >
                        <td className="py-2 pl-4 pr-2">
                          <Link
                            to={`/domains/${dom.id}`}
                            title={dom.host_display}
                            className="block truncate font-mono text-xs font-medium text-ink hover:text-brand transition-colors"
                          >
                            {dom.host_display}
                          </Link>
                        </td>
                        <td
                          className="py-2 px-2 text-xs text-ink-2 truncate"
                          title={categoryLabel(dom.category)}
                        >
                          {categoryLabel(dom.category)}
                        </td>
                        <td className="py-2 px-2 whitespace-nowrap">
                          <ScoreMeter score={dom.risk_score} />
                        </td>
                        {priorityQ.data.mode !== "pending" && (
                          <td className="py-2 px-2 whitespace-nowrap">
                            <StatusDot
                              tone={statusTone(dom.status)}
                              label={statusLabel(dom.status)}
                            />
                          </td>
                        )}
                        <td className="py-2 pl-2 pr-4 text-right font-mono text-[11.5px] text-ink-3 whitespace-nowrap">
                          {formatRelativeId(dom.last_seen_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Live Activity Feed */}
        <div className="xl:col-span-5 space-y-3">
          <div className="flex items-baseline justify-between gap-3">
            <p className="eyebrow">AKTIVITAS PIPELINE REALTIME</p>
            <Link
              to="/crawler-logs"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
            >
              <span>Buka konsol log</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="surface-panel divide-y divide-line max-h-[340px] overflow-y-auto">
            {degradedSources.slice(0, 2).map((src) => (
              <div
                key={`warn-${src.source_id}`}
                className="px-4 py-3 border-l-[2px] border-l-v-likely bg-v-likely-bg/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-ink truncate">
                    Sumber {src.name} {src.is_enabled ? "galat" : "nonaktif"}
                  </span>
                  <span className="font-mono text-[11px] text-v-likely shrink-0">
                    {src.consecutive_failures} err
                  </span>
                </div>
                <p className="text-xs text-ink-2 mt-0.5">
                  Periksa konfigurasi atau jalankan ulang di Konsol admin.
                </p>
              </div>
            ))}

            {events.length > 0 ? (
              events.slice(0, 8).map((ev) => (
                <div key={ev.id} className="px-4 py-2.5 hover:bg-panel-raised/50 transition-colors">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium text-ink truncate">
                      {ev.domain_id ? (
                        <Link to={`/domains/${ev.domain_id}`} className="hover:text-brand">
                          {ev.site_key || `Domain #${ev.domain_id}`}
                        </Link>
                      ) : (
                        ev.event_type
                      )}
                    </span>
                    <span className="font-mono text-[11px] text-ink-3 shrink-0">
                      {formatRelativeId(ev.created_at)}
                    </span>
                  </div>
                  <p className="text-xs text-ink-2 mt-0.5 line-clamp-2">{ev.message}</p>
                </div>
              ))
            ) : (
              <div className="px-4 py-6 text-xs text-ink-2 leading-relaxed">
                Menunggu peristiwa pipeline baru. Aktivitas discovery, analisis, atau keputusan
                analis akan mengalir di sini secara otomatis.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 5. Bottom 6/6 Reference Tables — Shared Identifiers & Source Health */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-6 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <p className="eyebrow">IDENTIFIER PEMBAYARAN &amp; KONTAK TERATAS</p>
            <Link
              to="/clusters"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
            >
              <span>Lihat klaster</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          <div className="surface-panel overflow-hidden">
            {entitiesQ.data && entitiesQ.data.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-ink-3">
                      <th className="py-2.5 pl-4 pr-3 font-medium">Jenis</th>
                      <th className="py-2.5 px-3 font-medium">Penyedia</th>
                      <th className="py-2.5 px-3 font-medium">Identifier</th>
                      <th className="py-2.5 pl-3 pr-4 text-right font-medium">Domain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {entitiesQ.data.map((e) => (
                      <tr key={e.id} className="h-9 hover:bg-panel-raised/60">
                        <td className="py-2 pl-4 pr-3 font-mono text-ink-3">{e.kind}</td>
                        <td className="py-2 px-3 text-ink">{e.provider || "-"}</td>
                        <td className="py-2 px-3 font-mono font-medium text-brand">{e.value}</td>
                        <td className="py-2 pl-3 pr-4 text-right font-mono font-medium tabular-nums text-ink">
                          {formatNumberId(e.domain_count)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="p-4 text-[13px] text-ink-2">
                Belum ada identifier pembayaran atau kontak publik yang terekstrak.
              </p>
            )}
          </div>
        </div>

        <div className="xl:col-span-6 space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <p className="eyebrow">PERFORMA SUMBER DISCOVERY</p>
            <Link
              to="/admin"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
            >
              <span>Kelola sumber</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          <div className="surface-panel overflow-hidden">
            {sourcesQ.data && sourcesQ.data.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-ink-3">
                      <th className="py-2.5 pl-4 pr-3 font-medium">Sumber</th>
                      <th className="py-2.5 px-3 font-medium">Status</th>
                      <th className="py-2.5 px-3 text-right font-medium">Kandidat</th>
                      <th className="py-2.5 px-3 text-right font-medium">Tinjauan</th>
                      <th className="py-2.5 pl-3 pr-4 text-right font-medium">ACC</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {sourcesQ.data.map((s) => (
                      <tr key={s.source_id} className="h-9 hover:bg-panel-raised/60">
                        <td className="py-2 pl-4 pr-3 font-medium text-ink">{s.name}</td>
                        <td className="py-2 px-3">
                          <StatusDot
                            tone={s.is_enabled && s.consecutive_failures === 0 ? "clear" : "likely"}
                            label={
                              s.is_enabled
                                ? s.consecutive_failures > 0
                                  ? `Galat (${s.consecutive_failures})`
                                  : "Aktif"
                                : "Nonaktif"
                            }
                          />
                        </td>
                        <td className="py-2 px-3 text-right font-mono tabular-nums text-ink-2">
                          {formatNumberId(s.candidates_seen)}
                        </td>
                        <td className="py-2 px-3 text-right font-mono tabular-nums text-ink-2">
                          {formatNumberId(s.reached_review)}
                        </td>
                        <td className="py-2 pl-3 pr-4 text-right font-mono font-medium tabular-nums text-v-clear">
                          {formatNumberId(s.confirmed)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="p-4 text-[13px] text-ink-2">Belum ada statistik sumber discovery.</p>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
