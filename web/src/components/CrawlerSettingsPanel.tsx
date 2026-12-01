import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { apiFetch } from "@/api/client";
import type { CrawlerSettingsRow, DiscoveryRunRow, SourceRow } from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox, Dialog, DialogContent } from "@/components/ui/dialog";
import { Input, Label, StatusDot, Textarea } from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import { formatNumberId, formatWib } from "@/lib/utils";

interface SourceFormState {
  id?: number;
  name: string;
  kind: SourceRow["kind"];
  interval_secs: string;
  trust_level: string;
  daily_quota: string;
  is_enabled: boolean;
  ctMode: "crt_sh" | "certstream";
  wsUrl: string;
  minScore: string;
  patternsText: string;
  urlsText: string;
  feeds: string[];
  extraConfigJson: string;
}

function sourceToForm(s: SourceRow): SourceFormState {
  const cfg = s.config || {};
  const patterns = Array.isArray(cfg.patterns) ? cfg.patterns.join("\n") : "";
  const urls = Array.isArray(cfg.urls) ? cfg.urls.join("\n") : "";
  const feeds = Array.isArray(cfg.feeds) ? cfg.feeds.map(String) : ["urlhaus_recent", "openphish"];
  const ctMode = cfg.mode === "certstream" ? "certstream" : "crt_sh";
  return {
    id: s.id,
    name: s.name,
    kind: s.kind,
    interval_secs: String(s.interval_secs),
    trust_level: String(s.trust_level),
    daily_quota: String(cfg.daily_quota ?? (ctMode === "certstream" ? 2000 : 500)),
    is_enabled: s.is_enabled,
    ctMode,
    wsUrl: typeof cfg.ws_url === "string" && cfg.ws_url.trim() ? cfg.ws_url : "wss://certstream.calidog.io",
    minScore: String(cfg.min_score ?? 2),
    patternsText: patterns,
    urlsText: urls,
    feeds,
    extraConfigJson: JSON.stringify(cfg, null, 2),
  };
}

function emptySourceForm(): SourceFormState {
  return {
    name: "",
    kind: "link_mining",
    interval_secs: "900",
    trust_level: "1",
    daily_quota: "300",
    is_enabled: true,
    ctMode: "crt_sh",
    wsUrl: "wss://certstream.calidog.io",
    minScore: "2",
    patternsText: "%pattern-a%\n%pattern-b%",
    urlsText: "",
    feeds: ["urlhaus_recent", "openphish"],
    extraConfigJson: "{}",
  };
}

function buildConfigFromForm(f: SourceFormState): Record<string, any> {
  const quota = Math.max(1, Number(f.daily_quota) || 500);
  if (f.kind === "ct_stream") {
    if (f.ctMode === "certstream") {
      const minScore = Math.min(5, Math.max(1, Number(f.minScore) || 2));
      return {
        mode: "certstream",
        ws_url: f.wsUrl.trim() || "wss://certstream.calidog.io",
        min_score: minScore,
        daily_quota: quota,
      };
    }
    const patterns = f.patternsText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    return { mode: "crt_sh", patterns, daily_quota: quota };
  }
  if (f.kind === "threat_feed") {
    return { feeds: f.feeds, daily_quota: quota };
  }
  if (f.kind === "link_mining") {
    const urls = f.urlsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    return { urls, daily_quota: quota };
  }
  if (f.kind === "search_api") {
    return { country: "id", hl: "id", daily_quota: quota };
  }
  try {
    const parsed = JSON.parse(f.extraConfigJson || "{}");
    return { ...parsed, daily_quota: quota };
  } catch {
    return { daily_quota: quota };
  }
}

function summarizeSourceConfig(s: SourceRow): string {
  const cfg = s.config || {};
  if (s.kind === "ct_stream" && cfg.mode === "certstream") {
    const minScore = cfg.min_score ?? 2;
    const quota = cfg.daily_quota ?? 2000;
    return `CertStream realtime · skor ≥ ${minScore} · kuota ${quota}/hari`;
  }
  if (s.kind === "ct_stream" && Array.isArray(cfg.patterns)) {
    return `Pola CT: ${cfg.patterns.join(", ")}`;
  }
  if (s.kind === "threat_feed" && Array.isArray(cfg.feeds)) {
    return `Feed: ${cfg.feeds.join(", ")}`;
  }
  if (s.kind === "link_mining" && Array.isArray(cfg.urls)) {
    return `${cfg.urls.length} URL target langsung`;
  }
  if (s.kind === "search_api") {
    return `Region ${cfg.country || "id"}, kuota ${cfg.daily_quota ?? 200}/hari`;
  }
  return `Kuota ${cfg.daily_quota ?? 500}/hari`;
}

export function CrawlerSettingsPanel({ onFeedback }: { onFeedback: (msg: string) => void }) {
  const qc = useQueryClient();

  const settingsQ = useQuery({
    queryKey: ["admin-crawler-settings"],
    queryFn: () => apiFetch<CrawlerSettingsRow>("/api/admin/crawler-settings"),
  });

  const sourcesQ = useQuery({
    queryKey: ["admin-sources"],
    queryFn: () => apiFetch<SourceRow[]>("/api/admin/sources"),
  });

  const runsQ = useQuery({
    queryKey: ["admin-discovery-runs"],
    queryFn: () => apiFetch<DiscoveryRunRow[]>("/api/admin/discovery-runs"),
  });

  const [form, setForm] = useState<CrawlerSettingsRow | null>(null);
  const [sourceDialogOpen, setSourceDialogOpen] = useState(false);
  const [sourceForm, setSourceForm] = useState<SourceFormState>(emptySourceForm());
  const [runningSourceId, setRunningSourceId] = useState<number | null>(null);

  useEffect(() => {
    if (settingsQ.data) {
      setForm(settingsQ.data);
    }
  }, [settingsQ.data]);

  const saveSettings = useMutation({
    mutationFn: (payload: Partial<CrawlerSettingsRow>) =>
      apiFetch<CrawlerSettingsRow>("/api/admin/crawler-settings", {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: (updated) => {
      setForm(updated);
      onFeedback("Pengaturan crawler berhasil disimpan dan langsung aktif pada pipeline.");
      qc.invalidateQueries({ queryKey: ["admin-crawler-settings"] });
      qc.invalidateQueries({ queryKey: ["admin-queues"] });
    },
    onError: (e: Error) => onFeedback(`Gagal menyimpan pengaturan crawler: ${e.message}`),
  });

  const toggleSource = useMutation({
    mutationFn: (s: SourceRow) =>
      apiFetch(`/api/admin/sources/${s.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: !s.is_enabled }),
      }),
    onSuccess: () => {
      onFeedback("Status sumber discovery diperbarui.");
      qc.invalidateQueries({ queryKey: ["admin-sources"] });
    },
    onError: (e: Error) => onFeedback(`Gagal memperbarui sumber: ${e.message}`),
  });

  const saveSource = useMutation({
    mutationFn: () => {
      const config = buildConfigFromForm(sourceForm);
      const interval = Math.max(60, Number(sourceForm.interval_secs) || 900);
      const trust = Math.min(2, Math.max(0, Number(sourceForm.trust_level) || 1));

      if (sourceForm.id) {
        return apiFetch<SourceRow>(`/api/admin/sources/${sourceForm.id}`, {
          method: "PATCH",
          body: JSON.stringify({
            config,
            interval_secs: interval,
            trust_level: trust,
            is_enabled: sourceForm.is_enabled,
          }),
        });
      }
      return apiFetch<SourceRow>("/api/admin/sources", {
        method: "POST",
        body: JSON.stringify({
          name: sourceForm.name.trim(),
          kind: sourceForm.kind,
          config,
          interval_secs: interval,
          trust_level: trust,
          is_enabled: sourceForm.is_enabled,
        }),
      });
    },
    onSuccess: (saved) => {
      setSourceDialogOpen(false);
      onFeedback(`Konfigurasi sumber "${saved.name}" tersimpan.`);
      qc.invalidateQueries({ queryKey: ["admin-sources"] });
    },
    onError: (e: Error) => onFeedback(`Gagal menyimpan sumber: ${e.message}`),
  });

  const runSourceNow = useMutation({
    mutationFn: (id: number) => {
      setRunningSourceId(id);
      return apiFetch<{ source_id: number; candidates_seen: number; new_domains: number }>(
        `/api/admin/sources/${id}/run`,
        { method: "POST" },
      );
    },
    onSuccess: (res) => {
      setRunningSourceId(null);
      onFeedback(
        `Eksekusi sumber selesai: ${res.candidates_seen} kandidat diperiksa, ${res.new_domains} domain baru masuk antrean fetch.`,
      );
      qc.invalidateQueries({ queryKey: ["admin-discovery-runs"] });
      qc.invalidateQueries({ queryKey: ["admin-sources"] });
      qc.invalidateQueries({ queryKey: ["domains"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e: Error) => {
      setRunningSourceId(null);
      onFeedback(`Eksekusi sumber gagal: ${e.message}`);
    },
  });

  const sourceNameById = new Map<number, string>();
  for (const s of sourcesQ.data ?? []) {
    sourceNameById.set(s.id, s.name);
  }

  return (
    <div className="space-y-6">
      {/* 1. Global Runtime Crawler Configuration */}
      <section className="surface-panel p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3 pb-3.5 border-b border-line">
          <div>
            <p className="eyebrow">PENGATURAN CRAWLER &amp; FETCHER GLOBAL</p>
            <p className="text-xs text-ink-2 mt-1">
              Berlaku langsung tanpa restart server. Pengambilan tetap pasif (HTTP GET) dengan SSRF
              guard.
              {form && (
                <span className="ml-1.5 font-mono text-ink-3">
                  Diperbarui: {formatWib(form.updated_at)}
                </span>
              )}
            </p>
          </div>
          {form && (
            <div className="flex items-center gap-3">
              <StatusDot
                tone={form.is_paused ? "likely" : "clear"}
                label={form.is_paused ? "Crawler dijeda" : "Crawler aktif"}
              />
              <Button
                variant={form.is_paused ? "default" : "outline"}
                size="sm"
                disabled={saveSettings.isPending}
                onClick={() => saveSettings.mutate({ is_paused: !form.is_paused })}
              >
                {form.is_paused ? "Lanjutkan" : "Jeda crawler"}
              </Button>
            </div>
          )}
        </div>

        {settingsQ.isLoading || !form ? (
          <DataStateBox
            state="loading"
            title="Memuat pengaturan crawler..."
            message="Mengambil konfigurasi runtime dari database."
          />
        ) : settingsQ.isError ? (
          <DataStateBox
            state="error"
            title="Gagal memuat pengaturan crawler"
            message={
              settingsQ.error instanceof Error ? settingsQ.error.message : "Terjadi kesalahan."
            }
            action={
              <Button variant="outline" onClick={() => settingsQ.refetch()}>
                Coba lagi
              </Button>
            }
          />
        ) : (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              saveSettings.mutate({
                fetch_concurrency: form.fetch_concurrency,
                per_host_min_interval_secs: form.per_host_min_interval_secs,
                connect_timeout_secs: form.connect_timeout_secs,
                total_timeout_secs: form.total_timeout_secs,
                max_redirects: form.max_redirects,
                max_body_kb: form.max_body_kb,
                refetch_after_days: form.refetch_after_days,
                max_attempts: form.max_attempts,
                enable_browser_screenshot: form.enable_browser_screenshot,
                enable_rdap: form.enable_rdap,
                enable_cloaking_probe: form.enable_cloaking_probe,
                user_agent_contact: form.user_agent_contact,
                t_llm: form.t_llm,
                llm_daily_budget_usd: form.llm_daily_budget_usd,
              });
            }}
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
              <div>
                <Label htmlFor="cs-conc">Konkurensi fetch</Label>
                <Input
                  id="cs-conc"
                  type="number"
                  min={1}
                  max={200}
                  value={form.fetch_concurrency}
                  onChange={(e) => setForm({ ...form, fetch_concurrency: Number(e.target.value) })}
                />
              </div>
              <div>
                <Label htmlFor="cs-rl">Jeda minimal/host (dtk)</Label>
                <Input
                  id="cs-rl"
                  type="number"
                  min={1}
                  max={3600}
                  value={form.per_host_min_interval_secs}
                  onChange={(e) =>
                    setForm({ ...form, per_host_min_interval_secs: Number(e.target.value) })
                  }
                />
              </div>
              <div>
                <Label htmlFor="cs-cto">Connect timeout (dtk)</Label>
                <Input
                  id="cs-cto"
                  type="number"
                  min={2}
                  max={30}
                  value={form.connect_timeout_secs}
                  onChange={(e) =>
                    setForm({ ...form, connect_timeout_secs: Number(e.target.value) })
                  }
                />
              </div>
              <div>
                <Label htmlFor="cs-tto">Total timeout (dtk)</Label>
                <Input
                  id="cs-tto"
                  type="number"
                  min={5}
                  max={60}
                  value={form.total_timeout_secs}
                  onChange={(e) => setForm({ ...form, total_timeout_secs: Number(e.target.value) })}
                />
              </div>

              <div>
                <Label htmlFor="cs-redir">Maks hop redirect</Label>
                <Input
                  id="cs-redir"
                  type="number"
                  min={0}
                  max={10}
                  value={form.max_redirects}
                  onChange={(e) => setForm({ ...form, max_redirects: Number(e.target.value) })}
                />
              </div>
              <div>
                <Label htmlFor="cs-body">Batas HTML (KB)</Label>
                <Input
                  id="cs-body"
                  type="number"
                  min={128}
                  max={10240}
                  value={form.max_body_kb}
                  onChange={(e) => setForm({ ...form, max_body_kb: Number(e.target.value) })}
                />
              </div>
              <div>
                <Label htmlFor="cs-refetch">Jendela refetch (hari)</Label>
                <Input
                  id="cs-refetch"
                  type="number"
                  min={1}
                  max={90}
                  value={form.refetch_after_days}
                  onChange={(e) =>
                    setForm({ ...form, refetch_after_days: Number(e.target.value) })
                  }
                />
              </div>
              <div>
                <Label htmlFor="cs-att">Maks retry</Label>
                <Input
                  id="cs-att"
                  type="number"
                  min={1}
                  max={10}
                  value={form.max_attempts}
                  onChange={(e) => setForm({ ...form, max_attempts: Number(e.target.value) })}
                />
              </div>

              <div>
                <Label htmlFor="cs-tllm">Ambang T_llm (0–100)</Label>
                <Input
                  id="cs-tllm"
                  type="number"
                  min={0}
                  max={100}
                  value={form.t_llm}
                  onChange={(e) => setForm({ ...form, t_llm: Number(e.target.value) })}
                />
              </div>
              <div>
                <Label htmlFor="cs-budget">Batas LLM harian (USD)</Label>
                <Input
                  id="cs-budget"
                  type="number"
                  step="0.5"
                  min={0}
                  value={form.llm_daily_budget_usd}
                  onChange={(e) =>
                    setForm({ ...form, llm_daily_budget_usd: Number(e.target.value) })
                  }
                />
              </div>
              <div className="sm:col-span-2">
                <Label htmlFor="cs-ua">URL kontak User-Agent bot</Label>
                <Input
                  id="cs-ua"
                  type="url"
                  value={form.user_agent_contact}
                  onChange={(e) => setForm({ ...form, user_agent_contact: e.target.value })}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 pt-3 border-t border-line">
              <div className="flex flex-wrap gap-5 text-xs text-ink-2">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.enable_browser_screenshot}
                    onChange={(e) =>
                      setForm({ ...form, enable_browser_screenshot: e.target.checked })
                    }
                    className="h-3.5 w-3.5 accent-brand"
                  />
                  Screenshot Chromium otomatis
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.enable_rdap}
                    onChange={(e) => setForm({ ...form, enable_rdap: e.target.checked })}
                    className="h-3.5 w-3.5 accent-brand"
                  />
                  Pengayaan metadata RDAP
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.enable_cloaking_probe ?? true}
                    onChange={(e) =>
                      setForm({ ...form, enable_cloaking_probe: e.target.checked })
                    }
                    className="h-3.5 w-3.5 accent-brand"
                  />
                  Deteksi cloaking (Desktop vs Mobile + Google Referer)
                </label>
              </div>

              <Button type="submit" variant="default" disabled={saveSettings.isPending}>
                {saveSettings.isPending ? "Menyimpan..." : "Simpan pengaturan"}
              </Button>
            </div>
          </form>
        )}
      </section>

      {/* 2. Discovery Sources */}
      <section className="surface-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="eyebrow">SUMBER DISCOVERY &amp; TARGET CRAWL</p>
            <p className="text-xs text-ink-2 mt-0.5">
              Atur interval, pola CT, feed ancaman, search API, atau daftar URL langsung.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setSourceForm(emptySourceForm());
              setSourceDialogOpen(true);
            }}
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Tambah sumber</span>
          </Button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-line bg-panel-subtle text-ink-3">
                <th className="py-2 pl-4 pr-3 font-medium">Nama sumber</th>
                <th className="py-2 px-3 font-medium">Jenis</th>
                <th className="py-2 px-3 font-medium">Konfigurasi</th>
                <th className="py-2 px-3 font-medium">Interval</th>
                <th className="py-2 px-3 font-medium">Status</th>
                <th className="py-2 pl-3 pr-4 font-medium text-right">Aksi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {(sourcesQ.data ?? []).map((s) => {
                const isRealtimeCt = s.kind === "ct_stream" && s.config?.mode === "certstream";
                const canRunNow = s.kind !== "manual" && s.kind !== "redirect" && !isRealtimeCt;
                return (
                  <tr key={s.id} className="h-10 hover:bg-panel-raised/60">
                    <td className="py-2 pl-4 pr-3 font-medium text-ink">{s.name}</td>
                    <td className="py-2 px-3 font-mono text-brand">{s.kind}</td>
                    <td className="py-2 px-3 text-ink-2 max-w-[240px] truncate">
                      {summarizeSourceConfig(s)}
                    </td>
                    <td className="py-2 px-3 font-mono text-ink-2">{s.interval_secs}s</td>
                    <td className="py-2 px-3">
                      <StatusDot
                        tone={s.is_enabled ? "clear" : "likely"}
                        label={
                          s.is_enabled
                            ? "Aktif"
                            : `Nonaktif${s.consecutive_failures > 0 ? ` (${s.consecutive_failures} err)` : ""}`
                        }
                      />
                    </td>
                    <td className="py-2 pl-3 pr-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setSourceForm(sourceToForm(s));
                            setSourceDialogOpen(true);
                          }}
                        >
                          Edit
                        </Button>
                        {canRunNow && (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={runningSourceId === s.id}
                            onClick={() => runSourceNow.mutate(s.id)}
                          >
                            {runningSourceId === s.id ? "Berjalan..." : "Jalankan"}
                          </Button>
                        )}
                        <Button variant="ghost" size="sm" onClick={() => toggleSource.mutate(s)}>
                          {s.is_enabled ? "Matikan" : "Aktifkan"}
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Recent Discovery Runs Log */}
      <section className="surface-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-line">
          <span className="eyebrow">RIWAYAT EKSEKUSI TERBARU</span>
        </div>
        {!runsQ.data || runsQ.data.length === 0 ? (
          <p className="p-4 text-[13px] text-ink-2">
            Belum ada riwayat eksekusi crawler. Tekan Jalankan pada salah satu sumber di atas.
          </p>
        ) : (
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
                {runsQ.data.map((r) => (
                  <tr key={r.id} className="h-9 hover:bg-panel-raised/60">
                    <td className="py-2 pl-4 pr-3 font-mono text-ink-2 whitespace-nowrap">
                      {formatWib(r.started_at)}
                    </td>
                    <td className="py-2 px-3 font-medium text-ink">
                      {sourceNameById.get(r.source_id) || `Sumber #${r.source_id}`}
                    </td>
                    <td className="py-2 px-3">
                      <StatusDot
                        tone={
                          r.status === "ok"
                            ? "clear"
                            : r.status === "failed"
                              ? "likely"
                              : "neutral"
                        }
                        label={r.status}
                      />
                    </td>
                    <td className="py-2 px-3 text-right font-mono tabular-nums text-ink-2">
                      {formatNumberId(r.candidates_seen)}
                    </td>
                    <td className="py-2 px-3 text-right font-mono tabular-nums font-medium text-v-clear">
                      {formatNumberId(r.new_domains)}
                    </td>
                    <td className="py-2 pl-3 pr-4 font-mono text-ink-3">{r.error || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Create / Edit Source Dialog */}
      <Dialog open={sourceDialogOpen} onOpenChange={setSourceDialogOpen}>
        <DialogContent
          title={sourceForm.id ? `Edit sumber: ${sourceForm.name}` : "Tambah sumber crawler"}
          description="Atur jenis sumber, jadwal interval crawl, kuota harian, dan target pola atau URL."
        >
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              saveSource.mutate();
            }}
          >
            {!sourceForm.id && (
              <>
                <div>
                  <Label htmlFor="src-name">Nama sumber</Label>
                  <Input
                    id="src-name"
                    required
                    placeholder="mis. Daftar target pantauan"
                    value={sourceForm.name}
                    onChange={(e) => setSourceForm({ ...sourceForm, name: e.target.value })}
                  />
                </div>
                <div>
                  <Label htmlFor="src-kind">Jenis sumber</Label>
                  <Select
                    id="src-kind"
                    value={sourceForm.kind}
                    onValueChange={(val) =>
                      setSourceForm({ ...sourceForm, kind: val as SourceRow["kind"] })
                    }
                    options={[
                      { value: "link_mining", label: "Target URL langsung (link_mining)" },
                      { value: "ct_stream", label: "Certificate Transparency crt.sh (ct_stream)" },
                      { value: "threat_feed", label: "Threat feed publik (threat_feed)" },
                      { value: "search_api", label: "Search API Indonesia (search_api)" },
                    ]}
                    ariaLabel="Pilih jenis sumber"
                  />
                </div>
              </>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
              <div>
                <Label htmlFor="src-interval">Interval (dtk)</Label>
                <Input
                  id="src-interval"
                  type="number"
                  min={60}
                  required
                  value={sourceForm.interval_secs}
                  onChange={(e) => setSourceForm({ ...sourceForm, interval_secs: e.target.value })}
                />
              </div>
              <div>
                <Label htmlFor="src-trust">Trust level</Label>
                <Select
                  id="src-trust"
                  value={sourceForm.trust_level}
                  onValueChange={(val) => setSourceForm({ ...sourceForm, trust_level: val })}
                  options={[
                    { value: "0", label: "0 (Rendah)" },
                    { value: "1", label: "1 (Normal)" },
                    { value: "2", label: "2 (Trusted)" },
                  ]}
                  ariaLabel="Pilih trust level"
                />
              </div>
              <div>
                <Label htmlFor="src-quota">Kuota harian</Label>
                <Input
                  id="src-quota"
                  type="number"
                  min={1}
                  value={sourceForm.daily_quota}
                  onChange={(e) => setSourceForm({ ...sourceForm, daily_quota: e.target.value })}
                />
              </div>
            </div>

            {sourceForm.kind === "ct_stream" && (
              <div className="space-y-3">
                <div>
                  <Label htmlFor="src-ct-mode">Mode CT Log</Label>
                  <Select
                    id="src-ct-mode"
                    value={sourceForm.ctMode}
                    onValueChange={(val) =>
                      setSourceForm({
                        ...sourceForm,
                        ctMode: val as "crt_sh" | "certstream",
                        daily_quota:
                          val === "certstream" && Number(sourceForm.daily_quota) < 1000
                            ? "2000"
                            : sourceForm.daily_quota,
                      })
                    }
                    options={[
                      { value: "crt_sh", label: "crt.sh polling berkala" },
                      { value: "certstream", label: "CertStream WebSocket realtime" },
                    ]}
                    ariaLabel="Pilih mode CT Log"
                  />
                </div>
                {sourceForm.ctMode === "certstream" ? (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="sm:col-span-2">
                      <Label htmlFor="src-ws-url">WebSocket URL (publik / self-hosted)</Label>
                      <Input
                        id="src-ws-url"
                        type="url"
                        placeholder="wss://certstream.calidog.io"
                        value={sourceForm.wsUrl}
                        onChange={(e) => setSourceForm({ ...sourceForm, wsUrl: e.target.value })}
                      />
                    </div>
                    <div>
                      <Label htmlFor="src-min-score">Skor minimal (1–5)</Label>
                      <Input
                        id="src-min-score"
                        type="number"
                        min={1}
                        max={5}
                        value={sourceForm.minScore}
                        onChange={(e) => setSourceForm({ ...sourceForm, minScore: e.target.value })}
                      />
                    </div>
                  </div>
                ) : (
                  <div>
                    <Label htmlFor="src-ct-patterns">Pola domain CT crt.sh (satu per baris)</Label>
                    <Textarea
                      id="src-ct-patterns"
                      placeholder={"%pattern-a%\n%pattern-b%"}
                      value={sourceForm.patternsText}
                      onChange={(e) =>
                        setSourceForm({ ...sourceForm, patternsText: e.target.value })
                      }
                    />
                  </div>
                )}
              </div>
            )}

            {sourceForm.kind === "link_mining" && (
              <div>
                <Label htmlFor="src-urls">Daftar URL target (satu per baris)</Label>
                <Textarea
                  id="src-urls"
                  placeholder={"https://target-a.example/\nhttps://target-b.example/"}
                  value={sourceForm.urlsText}
                  onChange={(e) => setSourceForm({ ...sourceForm, urlsText: e.target.value })}
                />
              </div>
            )}

            {sourceForm.kind === "threat_feed" && (
              <div className="space-y-2">
                <p className="text-xs font-medium text-ink-2">Pilih threat feed publik</p>
                {["urlhaus_recent", "openphish"].map((feed) => {
                  const checked = sourceForm.feeds.includes(feed);
                  return (
                    <label key={feed} className="flex items-center gap-2 text-xs text-ink">
                      <input
                        type="checkbox"
                        checked={checked}
                        className="h-3.5 w-3.5 accent-brand"
                        onChange={(e) => {
                          if (e.target.checked) {
                            setSourceForm({ ...sourceForm, feeds: [...sourceForm.feeds, feed] });
                          } else {
                            setSourceForm({
                              ...sourceForm,
                              feeds: sourceForm.feeds.filter((x) => x !== feed),
                            });
                          }
                        }}
                      />
                      <span className="font-mono">{feed}</span>
                    </label>
                  );
                })}
              </div>
            )}

            <label className="flex items-center gap-2 text-xs text-ink-2 cursor-pointer">
              <input
                type="checkbox"
                checked={sourceForm.is_enabled}
                onChange={(e) => setSourceForm({ ...sourceForm, is_enabled: e.target.checked })}
                className="h-3.5 w-3.5 accent-brand"
              />
              Aktifkan sumber dalam penjadwalan otomatis
            </label>

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" onClick={() => setSourceDialogOpen(false)}>
                Batal
              </Button>
              <Button type="submit" variant="default" disabled={saveSource.isPending}>
                {saveSource.isPending ? "Menyimpan..." : "Simpan sumber"}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
