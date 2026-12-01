import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play, Search, Trash2 } from "lucide-react";
import { apiFetch } from "@/api/client";
import type { CrawlerLogsSnapshot, FindingEvent, UserRole } from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  Input,
  NoticeBanner,
  PageHeader,
  SegmentedControl,
  StatusDot,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import { cn, formatNumberId, formatWib } from "@/lib/utils";

type StageFilter =
  | "all"
  | "discovery"
  | "fetch"
  | "analyze"
  | "screenshot"
  | "finding"
  | "recheck"
  | "error";

const STAGE_TABS: { value: StageFilter; label: string }[] = [
  { value: "all", label: "Semua" },
  { value: "discovery", label: "Discovery" },
  { value: "fetch", label: "Fetch" },
  { value: "analyze", label: "Analisis" },
  { value: "screenshot", label: "Screenshot" },
  { value: "finding", label: "Temuan" },
  { value: "recheck", label: "Recheck" },
  { value: "error", label: "Error" },
];

const SSE_EVENT_TYPES = [
  "crawler.discovery",
  "crawler.queued",
  "crawler.fetch",
  "crawler.analyze",
  "crawler.cloaking",
  "crawler.screenshot",
  "crawler.recheck",
  "crawler.error",
  "finding.created",
  "domain.status_changed",
  "report.status_changed",
  "source.health",
];

function classifyStage(eventType: string): StageFilter {
  if (eventType === "crawler.error" || eventType === "source.health") return "error";
  if (eventType === "crawler.discovery") return "discovery";
  if (eventType === "crawler.queued" || eventType === "crawler.fetch") return "fetch";
  if (eventType === "crawler.analyze" || eventType === "crawler.cloaking") return "analyze";
  if (eventType === "crawler.screenshot") return "screenshot";
  if (eventType === "crawler.recheck") return "recheck";
  return "finding";
}

function stageMeta(ev: FindingEvent): { label: string; gutter: string; text: string } {
  switch (ev.event_type) {
    case "crawler.error":
      return { label: "ERR", gutter: "border-l-v-likely", text: "text-v-likely" };
    case "source.health":
      return { label: "HLTH", gutter: "border-l-v-suspected", text: "text-v-suspected" };
    case "crawler.discovery":
      return { label: "DISC", gutter: "border-l-v-info", text: "text-v-info" };
    case "crawler.queued":
      return { label: "QUE", gutter: "border-l-line-strong", text: "text-ink-3" };
    case "crawler.fetch":
      return {
        label: "FTCH",
        gutter: ev.status === "rate_limited" ? "border-l-v-suspected" : "border-l-v-info",
        text: ev.status === "rate_limited" ? "text-v-suspected" : "text-v-info",
      };
    case "crawler.analyze":
      return { label: "ANLZ", gutter: "border-l-v-violet", text: "text-v-violet" };
    case "crawler.cloaking":
      return { label: "CLOK", gutter: "border-l-v-suspected", text: "text-v-suspected" };
    case "crawler.screenshot":
      return { label: "SHOT", gutter: "border-l-v-clear", text: "text-v-clear" };
    case "crawler.recheck":
      return { label: "RCHK", gutter: "border-l-line-strong", text: "text-ink-3" };
    case "finding.created":
      return { label: "FIND", gutter: "border-l-v-clear", text: "text-v-clear" };
    case "domain.status_changed":
      return { label: "STAT", gutter: "border-l-v-suspected", text: "text-v-suspected" };
    default:
      return { label: "SYS", gutter: "border-l-line-strong", text: "text-ink-3" };
  }
}

function formatWibTime(iso: string): string {
  try {
    const dt = new Date(iso);
    return new Intl.DateTimeFormat("id-ID", {
      timeZone: "Asia/Jakarta",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(dt);
  } catch {
    return formatWib(iso);
  }
}

export function CrawlerLogsPage({ userRole }: { userRole: UserRole }) {
  const isAdmin = userRole === "admin";
  const qc = useQueryClient();

  const [logs, setLogs] = useState<FindingEvent[]>([]);
  const [sseState, setSseState] = useState<"connecting" | "live" | "reconnecting">("connecting");
  const [uiPaused, setUiPaused] = useState(false);
  const [bufferedCount, setBufferedCount] = useState(0);
  const [stageFilter, setStageFilter] = useState<StageFilter>("all");
  const [searchText, setSearchText] = useState("");
  const [selectedSourceId, setSelectedSourceId] = useState<string>("");
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const uiPausedRef = useRef(false);
  const pendingBufferRef = useRef<FindingEvent[]>([]);

  useEffect(() => {
    uiPausedRef.current = uiPaused;
  }, [uiPaused]);

  const snapQ = useQuery({
    queryKey: ["crawler-logs-snapshot"],
    queryFn: () => apiFetch<CrawlerLogsSnapshot>("/api/crawler/logs"),
    refetchInterval: 4_000,
  });

  useEffect(() => {
    if (!snapQ.data?.logs) return;
    setLogs((prev) => {
      const seen = new Set(prev.map((x) => x.id));
      const merged = [...prev];
      for (const item of snapQ.data.logs) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          merged.push(item);
        }
      }
      merged.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
      return merged.slice(0, 350);
    });
  }, [snapQ.data?.logs]);

  useEffect(() => {
    const enabledSources = snapQ.data?.sources?.filter((s) => s.is_enabled) ?? [];
    if (!selectedSourceId && enabledSources.length > 0) {
      setSelectedSourceId(String(enabledSources[0].id));
    }
  }, [snapQ.data?.sources, selectedSourceId]);

  useEffect(() => {
    const es = new EventSource("/api/events", { withCredentials: true });
    const onMessage = (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as FindingEvent;
        if (uiPausedRef.current) {
          pendingBufferRef.current = [parsed, ...pendingBufferRef.current].slice(0, 200);
          setBufferedCount(pendingBufferRef.current.length);
          return;
        }
        setLogs((prev) => {
          if (prev.some((x) => x.id === parsed.id)) return prev;
          return [parsed, ...prev].slice(0, 350);
        });
      } catch {
        // ignore heartbeat
      }
    };

    es.onopen = () => setSseState("live");
    es.onerror = () => setSseState("reconnecting");
    for (const evType of SSE_EVENT_TYPES) {
      es.addEventListener(evType, onMessage);
    }
    return () => es.close();
  }, []);

  const toggleUiStream = () => {
    if (uiPaused) {
      const pending = pendingBufferRef.current;
      pendingBufferRef.current = [];
      setBufferedCount(0);
      if (pending.length > 0) {
        setLogs((prev) => {
          const seen = new Set(prev.map((x) => x.id));
          const merged = [...pending.filter((x) => !seen.has(x.id)), ...prev];
          merged.sort(
            (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
          );
          return merged.slice(0, 350);
        });
      }
      setUiPaused(false);
    } else {
      setUiPaused(true);
    }
  };

  const toggleCrawlerMutation = useMutation({
    mutationFn: (nextPaused: boolean) =>
      apiFetch("/api/admin/crawler-settings", {
        method: "PATCH",
        body: JSON.stringify({ is_paused: nextPaused }),
      }),
    onSuccess: (_d, nextPaused) => {
      setActionNotice(nextPaused ? "Crawler backend dijeda." : "Crawler backend diaktifkan kembali.");
      qc.invalidateQueries({ queryKey: ["crawler-logs-snapshot"] });
    },
    onError: (e: Error) => setActionNotice(`Gagal mengubah status crawler: ${e.message}`),
  });

  const runSourceMutation = useMutation({
    mutationFn: (sourceId: string) =>
      apiFetch<{ candidates_seen: number; new_domains: number }>(
        `/api/admin/sources/${sourceId}/run`,
        { method: "POST" },
      ),
    onSuccess: (res) => {
      setActionNotice(
        `Discovery manual selesai: ${res.candidates_seen} kandidat diperiksa, ${res.new_domains} domain baru.`,
      );
      qc.invalidateQueries({ queryKey: ["crawler-logs-snapshot"] });
    },
    onError: (e: Error) => setActionNotice(`Gagal menjalankan sumber discovery: ${e.message}`),
  });

  const filteredLogs = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return logs.filter((ev) => {
      if (stageFilter !== "all" && classifyStage(ev.event_type) !== stageFilter) return false;
      if (q) {
        const hay = `${ev.site_key ?? ""} ${ev.message} ${ev.event_type} ${ev.status ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [logs, stageFilter, searchText]);

  const queues = snapQ.data?.queues;
  const isBackendPaused = snapQ.data?.is_paused ?? false;
  const sources = snapQ.data?.sources ?? [];
  const discoveryRuns = snapQ.data?.discovery_runs ?? [];
  const sourceMap = useMemo(() => new Map(sources.map((s) => [s.id, s.name])), [sources]);

  const certstreamSource = useMemo(
    () => sources.find((s) => s.kind === "ct_stream" && s.config?.mode === "certstream"),
    [sources],
  );
  const certstreamStatus = useMemo(() => {
    if (!certstreamSource || !certstreamSource.is_enabled || isBackendPaused) {
      return { tone: "neutral" as const, label: "CertStream: Nonaktif", pulse: false };
    }
    const latest = logs.find(
      (ev) =>
        ev.event_type === "crawler.discovery" &&
        typeof ev.status === "string" &&
        ev.status.startsWith("certstream_"),
    );
    if (latest?.status === "certstream_connected") {
      return { tone: "clear" as const, label: "CertStream: Terhubung", pulse: true };
    }
    if (latest?.status === "certstream_reconnecting") {
      return { tone: "suspected" as const, label: "CertStream: Reconnecting", pulse: false };
    }
    if (latest?.status === "certstream_quota") {
      return { tone: "suspected" as const, label: "CertStream: Kuota tercapai", pulse: false };
    }
    return { tone: "info" as const, label: "CertStream: Menyambung...", pulse: false };
  }, [certstreamSource, isBackendPaused, logs]);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="TELEMETRI PIPELINE REALTIME"
        title="Log crawler"
        description={
          <span className="inline-flex flex-wrap items-center gap-4">
            <StatusDot
              tone={sseState === "live" ? "clear" : "suspected"}
              pulse={sseState === "live"}
              label={
                sseState === "live"
                  ? "SSE tersambung"
                  : sseState === "connecting"
                    ? "Menyambung..."
                    : "Menyambung ulang..."
              }
            />
            <StatusDot
              tone={isBackendPaused ? "likely" : "info"}
              label={`Worker: ${isBackendPaused ? "Dijeda" : "Aktif"}`}
            />
            {certstreamSource && (
              <StatusDot
                tone={certstreamStatus.tone}
                pulse={certstreamStatus.pulse}
                label={certstreamStatus.label}
              />
            )}
          </span>
        }
        actions={
          <>
            <Button
              type="button"
              variant={uiPaused ? "default" : "outline"}
              size="sm"
              onClick={toggleUiStream}
            >
              {uiPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              <span>{uiPaused ? `Lanjutkan (${bufferedCount})` : "Jeda stream"}</span>
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setLogs([]);
                pendingBufferRef.current = [];
                setBufferedCount(0);
              }}
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Bersihkan</span>
            </Button>
            {isAdmin && (
              <Button
                type="button"
                variant={isBackendPaused ? "default" : "secondary"}
                size="sm"
                disabled={toggleCrawlerMutation.isPending}
                onClick={() => toggleCrawlerMutation.mutate(!isBackendPaused)}
              >
                {isBackendPaused ? "Aktifkan crawler" : "Jeda crawler"}
              </Button>
            )}
          </>
        }
      />

      {actionNotice && (
        <NoticeBanner tone="info" onDismiss={() => setActionNotice(null)}>
          {actionNotice}
        </NoticeBanner>
      )}

      {/* Single Hairline Queue Strip (replaces 5 separate metric cards) */}
      <section className="grid grid-cols-2 sm:grid-cols-5 border-y border-line divide-y sm:divide-y-0 sm:divide-x divide-line">
        {[
          { label: "Antrean fetch", value: queues?.fetch_len ?? 0 },
          { label: "Antrean analisis", value: queues?.analyze_len ?? 0 },
          { label: "Antrean recheck", value: queues?.recheck_len ?? 0 },
          { label: "Menunggu retry", value: queues?.retry_len ?? 0 },
          {
            label: "Dead letter",
            value: queues?.dlq_open ?? 0,
            alert: (queues?.dlq_open ?? 0) > 0,
          },
        ].map((q, idx) => (
          <div key={q.label} className={cn("py-3.5", idx === 0 ? "sm:pr-4" : "sm:px-4")}>
            <p className="text-xs text-ink-3">{q.label}</p>
            <p
              className={cn(
                "font-mono text-xl font-semibold tabular-nums mt-0.5",
                q.alert ? "text-v-likely" : "text-ink",
              )}
            >
              {formatNumberId(q.value)}
            </p>
          </div>
        ))}
      </section>

      {/* Admin Quick Discovery Trigger */}
      {isAdmin && sources.length > 0 && (
        <div className="surface-panel p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="min-w-0">
            <p className="text-[13px] font-medium text-ink">Picu sumber discovery manual</p>
            <p className="text-xs text-ink-2">
              Jalankan satu sumber untuk mengamati kandidat masuk secara langsung.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
            <div className="sm:w-64">
              <Select
                ariaLabel="Pilih sumber discovery"
                value={selectedSourceId}
                onValueChange={setSelectedSourceId}
                options={sources.map((s) => ({
                  value: String(s.id),
                  label: `${s.name} (${s.kind})${!s.is_enabled ? " [nonaktif]" : ""}`,
                }))}
              />
            </div>
            <Button
              type="button"
              variant="secondary"
              disabled={!selectedSourceId || runSourceMutation.isPending}
              onClick={() => runSourceMutation.mutate(selectedSourceId)}
            >
              {runSourceMutation.isPending ? "Menjalankan..." : "Jalankan"}
            </Button>
          </div>
        </div>
      )}

      {/* Stage Filter & Search */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <SegmentedControl
          value={stageFilter}
          onChange={setStageFilter}
          ariaLabel="Filter tahap crawler"
          options={STAGE_TABS}
        />
        <div className="relative w-full xl:w-64">
          <Search className="w-3.5 h-3.5 text-ink-3 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            placeholder="Filter domain atau pesan..."
            aria-label="Filter log crawler"
            className="pl-8"
          />
        </div>
      </div>

      {/* Terminal-Like Log Stream */}
      <section className="surface-panel overflow-hidden">
        <div className="px-4 py-2.5 border-b border-line bg-panel-subtle flex items-center justify-between text-[11.5px] font-mono text-ink-3">
          <span>STREAM ({filteredLogs.length} BARIS)</span>
          <span>MAKS 350 ENTRI · WIB</span>
        </div>

        {snapQ.isLoading && logs.length === 0 ? (
          <div className="p-4">
            <DataStateBox
              state="loading"
              title="Menghubungkan ke stream crawler..."
              message="Memuat riwayat aktivitas terbaru dan membuka sambungan SSE."
            />
          </div>
        ) : snapQ.isError && logs.length === 0 ? (
          <div className="p-4">
            <DataStateBox
              state="error"
              title="Gagal memuat status crawler"
              message={
                snapQ.error instanceof Error ? snapQ.error.message : "Terjadi gangguan jaringan."
              }
              action={
                <Button variant="outline" onClick={() => snapQ.refetch()}>
                  Coba lagi
                </Button>
              }
            />
          </div>
        ) : filteredLogs.length === 0 ? (
          <p className="p-6 text-[13px] text-ink-2">
            Belum ada baris log untuk filter ini. Ajukan URL atau jalankan discovery untuk melihat
            aktivitas crawler.
          </p>
        ) : (
          <div
            role="log"
            aria-live={uiPaused ? "off" : "polite"}
            className="max-h-[540px] overflow-y-auto bg-canvas divide-y divide-line/60 font-mono text-xs"
          >
            {filteredLogs.map((ev) => {
              const meta = stageMeta(ev);
              return (
                <div
                  key={ev.id}
                  className={cn(
                    "px-3.5 py-2 border-l-2 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-3 hover:bg-panel-raised/50",
                    meta.gutter,
                  )}
                >
                  <div className="flex items-center gap-2.5 shrink-0">
                    <span className="text-[11px] text-ink-3 tabular-nums">
                      {formatWibTime(ev.created_at)}
                    </span>
                    <span className={cn("w-10 text-[11px] font-semibold", meta.text)}>
                      {meta.label}
                    </span>
                  </div>
                  <div className="min-w-0 flex-1 break-words leading-relaxed">
                    {ev.domain_id && ev.site_key && (
                      <Link
                        to={`/domains/${ev.domain_id}`}
                        className="font-semibold text-brand hover:underline mr-2 break-all"
                      >
                        {ev.site_key}
                      </Link>
                    )}
                    {ev.risk_score !== null && ev.risk_score !== undefined && (
                      <span className="text-[11px] font-semibold text-v-likely mr-2 tabular-nums">
                        [{ev.risk_score}/100]
                      </span>
                    )}
                    <span className="text-ink-2">{ev.message}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Recent Discovery Runs */}
      {discoveryRuns.length > 0 && (
        <section className="space-y-3">
          <p className="eyebrow">RIWAYAT EKSEKUSI DISCOVERY TERAKHIR</p>
          <div className="surface-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-line bg-panel-subtle text-ink-3">
                    <th className="py-2 pl-4 pr-3 font-medium">Waktu mulai (WIB)</th>
                    <th className="py-2 px-3 font-medium">Sumber</th>
                    <th className="py-2 px-3 font-medium">Status</th>
                    <th className="py-2 px-3 font-medium text-right">Kandidat</th>
                    <th className="py-2 px-3 font-medium text-right">Baru</th>
                    <th className="py-2 pl-3 pr-4 font-medium">Catatan</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {discoveryRuns.slice(0, 8).map((run) => (
                    <tr key={run.id} className="h-9 hover:bg-panel-raised/60">
                      <td className="py-2 pl-4 pr-3 font-mono text-ink-2 whitespace-nowrap">
                        {formatWib(run.started_at)}
                      </td>
                      <td className="py-2 px-3 font-medium text-ink">
                        {sourceMap.get(run.source_id) || `Sumber #${run.source_id}`}
                      </td>
                      <td className="py-2 px-3">
                        <StatusDot
                          tone={
                            run.status === "ok"
                              ? "clear"
                              : run.status === "failed"
                                ? "likely"
                                : "neutral"
                          }
                          label={run.status}
                        />
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-right text-ink-2">
                        {formatNumberId(run.candidates_seen)}
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-right text-v-clear font-medium">
                        {formatNumberId(run.new_domains)}
                      </td>
                      <td className="py-2 pl-3 pr-4 font-mono text-ink-3 break-all">
                        {run.error || "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
