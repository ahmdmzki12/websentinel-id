import React, { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Check, FilePlus2, RefreshCw, SkipForward, X } from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  ChannelTemplate,
  DomainDetailResponse,
  DomainRow,
  ReportRow,
  UserRole,
} from "@/api/types";
import { EvidenceCard } from "@/components/EvidenceCard";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  Input,
  Kbd,
  Label,
  NoticeBanner,
  PageHeader,
  ScoreMeter,
  Textarea,
  VerdictTag,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import {
  categoryLabel,
  cn,
  verdictBadgeVariant,
  verdictLabel,
} from "@/lib/utils";

const RQ_FILTER_CATS = [
  { value: "", label: "Semua kategori" },
  { value: "online_gambling", label: "Diduga judi daring" },
  { value: "phishing", label: "Diduga phishing" },
  { value: "online_scam", label: "Diduga penipuan" },
  { value: "illegal_lending", label: "Diduga pinjol ilegal" },
  { value: "illegal_investment", label: "Diduga investasi ilegal" },
];

const RQ_CORRECTION_CATS = [
  { value: "", label: "Pertahankan kategori saat ini" },
  { value: "online_gambling", label: "Diduga judi daring" },
  { value: "phishing", label: "Diduga phishing" },
  { value: "online_scam", label: "Diduga penipuan daring" },
  { value: "illegal_lending", label: "Diduga pinjol ilegal" },
  { value: "illegal_investment", label: "Diduga investasi ilegal" },
  { value: "benign", label: "Jinak (false positive)" },
];

export function ReviewQueuePage({ userRole }: { userRole: UserRole }) {
  const [category, setCategory] = useState("");
  const [minScore, setMinScore] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [notes, setNotes] = useState("");
  const [correctedCat, setCorrectedCat] = useState("");
  const [addAllowlist, setAddAllowlist] = useState(false);
  const [channel, setChannel] = useState("aduankonten_web");
  const [channelAutoSetForId, setChannelAutoSetForId] = useState<number | null>(null);
  const [targetDraftId, setTargetDraftId] = useState("");
  const [feedback, setFeedback] = useState<{
    kind: "ok" | "err";
    msg: string;
    showReportsLink?: boolean;
  } | null>(null);

  const navigate = useNavigate();
  const qc = useQueryClient();
  const canReview = userRole === "admin" || userRole === "reviewer";

  const queueQ = useQuery({
    queryKey: ["review-queue", category, minScore],
    queryFn: () => {
      const p = new URLSearchParams();
      if (category) p.set("category", category);
      if (minScore) p.set("min_score", minScore);
      p.set("limit", "50");
      return apiFetch<{ items: DomainRow[]; next_cursor: string | null }>(
        `/api/review-queue?${p.toString()}`,
      );
    },
  });

  const items = queueQ.data?.items ?? [];
  const currentIndex = items.findIndex((i) => i.id === selectedId);

  useEffect(() => {
    if (items.length > 0 && (!selectedId || !items.some((i) => i.id === selectedId))) {
      setSelectedId(items[0].id);
    } else if (items.length === 0) {
      setSelectedId(null);
    }
  }, [items, selectedId]);

  const detailQ = useQuery({
    queryKey: ["domain-detail", selectedId],
    queryFn: () => apiFetch<DomainDetailResponse>(`/api/domains/${selectedId}`),
    enabled: selectedId !== null,
  });

  const channelsQ = useQuery({
    queryKey: ["report-channels"],
    queryFn: () => apiFetch<ChannelTemplate[]>("/api/reports/channels"),
    enabled: canReview,
  });

  const reportsQ = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<ReportRow[]>("/api/reports"),
    enabled: canReview,
  });

  const editableReports = (reportsQ.data ?? []).filter(
    (r) => r.status === "draft" || r.status === "ready",
  );

  useEffect(() => {
    if (!targetDraftId && editableReports.length > 0) {
      setTargetDraftId(String(editableReports[0].id));
    } else if (targetDraftId && !editableReports.some((r) => String(r.id) === targetDraftId)) {
      setTargetDraftId(editableReports.length > 0 ? String(editableReports[0].id) : "");
    }
  }, [editableReports, targetDraftId]);

  useEffect(() => {
    if (detailQ.data && channelAutoSetForId !== detailQ.data.domain.id) {
      setChannelAutoSetForId(detailQ.data.domain.id);
      if (detailQ.data.domain.is_institutional) {
        setChannel("csirt_notice");
      } else if (channel === "csirt_notice") {
        setChannel("aduankonten_web");
      }
    }
  }, [detailQ.data, channelAutoSetForId, channel]);

  const invalidateReviewQueries = () => {
    qc.invalidateQueries({ queryKey: ["review-queue"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["domains"] });
    qc.invalidateQueries({ queryKey: ["confirmed-domains"] });
    qc.invalidateQueries({ queryKey: ["reports"] });
    qc.invalidateQueries({ queryKey: ["report-detail"] });
  };

  const reviewMutation = useMutation({
    mutationFn: (decision: "confirm" | "reject" | "need_info") =>
      apiFetch(`/api/domains/${selectedId}/reviews`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          corrected_category: correctedCat || null,
          notes: notes.trim() || null,
          add_to_allowlist: decision === "reject" ? addAllowlist : false,
        }),
      }),
    onSuccess: (_data, decision) => {
      const lbl =
        decision === "confirm"
          ? "Konfirmasi"
          : decision === "reject"
            ? "Penolakan"
            : "Permintaan fetch ulang";
      setFeedback({
        kind: "ok",
        msg:
          decision === "confirm"
            ? "Domain dikonfirmasi dan siap dikemas ke Paket Laporan."
            : `Keputusan ${lbl} tercatat dan diaudit.`,
        showReportsLink: decision === "confirm",
      });
      setNotes("");
      setCorrectedCat("");
      setAddAllowlist(false);
      invalidateReviewQueries();
    },
    onError: (e: Error) => setFeedback({ kind: "err", msg: `Gagal menyimpan keputusan: ${e.message}` }),
  });

  const confirmAndReportMutation = useMutation({
    mutationFn: async (existingReportId?: number) => {
      if (!selectedId) throw new Error("Pilih domain terlebih dahulu.");
      const domainId = selectedId;
      await apiFetch(`/api/domains/${domainId}/reviews`, {
        method: "POST",
        body: JSON.stringify({
          decision: "confirm",
          corrected_category: correctedCat || null,
          notes: notes.trim() || "Di-ACC untuk pelaporan",
          add_to_allowlist: false,
        }),
      });
      if (existingReportId) {
        return apiFetch<ReportRow>(`/api/reports/${existingReportId}/items`, {
          method: "POST",
          body: JSON.stringify({ domain_id: domainId }),
        });
      }
      return apiFetch<ReportRow>("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          domain_ids: [domainId],
          channel,
          title: null,
        }),
      });
    },
    onSuccess: (rep) => {
      setNotes("");
      setCorrectedCat("");
      setAddAllowlist(false);
      invalidateReviewQueries();
      navigate(`/reports?selected=${rep.id}`);
    },
    onError: (e: Error) => {
      invalidateReviewQueries();
      setFeedback({ kind: "err", msg: `Gagal mengemas ke paket laporan: ${e.message}` });
    },
  });

  const bulkClusterMutation = useMutation({
    mutationFn: (payload: { clusterId: number; decision: "confirm" | "reject" }) =>
      apiFetch<{ reviewed_count: number }>(`/api/clusters/${payload.clusterId}/bulk-review`, {
        method: "POST",
        body: JSON.stringify({
          decision: payload.decision,
          notes: notes.trim() || "Aksi massal klaster",
        }),
      }),
    onSuccess: (res, payload) => {
      setFeedback({
        kind: "ok",
        msg: `Aksi massal klaster selesai: ${res.reviewed_count} domain diperbarui.`,
        showReportsLink: payload.decision === "confirm" && res.reviewed_count > 0,
      });
      invalidateReviewQueries();
    },
  });

  const isSubmitting = reviewMutation.isPending || confirmAndReportMutation.isPending;
  const channelOptions =
    (channelsQ.data ?? []).length > 0
      ? (channelsQ.data ?? []).map((c) => ({ value: c.channel, label: c.display_name }))
      : [{ value: "aduankonten_web", label: "AduanKonten.id (Web Komdigi)" }];
  const isBlockingChannel =
    channel === "aduankonten_web" || channel === "aduankonten_wa" || channel === "stop_judol_wa";
  const showInstitutionalGuardrail = Boolean(
    detailQ.data?.domain.is_institutional && isBlockingChannel,
  );

  // Keyboard triage shortcuts: J/K move, A or C confirm, R reject
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
      if (items.length === 0) return;
      const idx = items.findIndex((i) => i.id === selectedId);
      const key = e.key.toLowerCase();

      if (key === "j") {
        e.preventDefault();
        const next = items[Math.min(idx + 1, items.length - 1)];
        if (next) setSelectedId(next.id);
      } else if (key === "k") {
        e.preventDefault();
        const prev = items[Math.max(idx - 1, 0)];
        if (prev) setSelectedId(prev.id);
      } else if ((key === "a" || key === "c") && canReview && selectedId && !isSubmitting) {
        e.preventDefault();
        reviewMutation.mutate("confirm");
      } else if (key === "r" && canReview && selectedId && !isSubmitting) {
        e.preventDefault();
        reviewMutation.mutate("reject");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [items, selectedId, canReview, isSubmitting, reviewMutation]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={
          items.length > 0 && currentIndex >= 0
            ? `TRIASE KASUS · ${currentIndex + 1} DARI ${items.length}`
            : "TRIASE KASUS"
        }
        title="Antrean tinjauan analis"
        description={
          <span className="inline-flex flex-wrap items-center gap-1.5">
            <span>Diurutkan dari prioritas tertinggi. Pintasan:</span>
            <Kbd>J</Kbd>
            <Kbd>K</Kbd>
            <span>navigasi,</span>
            <Kbd>A</Kbd>
            <span>konfirmasi,</span>
            <Kbd>R</Kbd>
            <span>tolak.</span>
          </span>
        }
        actions={
          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 w-full lg:w-auto">
            <div className="w-full sm:w-48">
              <Select
                id="rq-cat"
                value={category}
                onValueChange={setCategory}
                options={RQ_FILTER_CATS}
                ariaLabel="Filter kategori"
              />
            </div>
            <div className="w-full sm:w-28">
              <Input
                id="rq-score"
                type="number"
                min={0}
                max={100}
                placeholder="Skor min"
                aria-label="Skor minimum"
                value={minScore}
                onChange={(e) => setMinScore(e.target.value)}
              />
            </div>
          </div>
        }
      />

      {feedback && (
        <NoticeBanner
          tone={feedback.kind === "err" ? "likely" : "clear"}
          onDismiss={() => setFeedback(null)}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{feedback.msg}</span>
            {feedback.showReportsLink && (
              <Link
                to="/reports?create=1"
                className="inline-flex items-center gap-1 font-medium text-brand hover:underline shrink-0"
              >
                <span>Buka Paket Laporan</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            )}
          </div>
        </NoticeBanner>
      )}

      {queueQ.isLoading ? (
        <DataStateBox
          state="loading"
          title="Memuat antrean tinjauan..."
          message="Mengambil kandidat berstatus menunggu tinjauan dari server."
        />
      ) : queueQ.isError ? (
        <DataStateBox
          state="error"
          title="Gagal memuat antrean"
          message={queueQ.error instanceof Error ? queueQ.error.message : "Terjadi kesalahan."}
          action={
            <Button variant="outline" onClick={() => queueQ.refetch()}>
              Coba lagi
            </Button>
          }
        />
      ) : items.length === 0 ? (
        <DataStateBox
          state="empty"
          title="Antrean tinjauan kosong"
          message="Semua kandidat yang memenuhi ambang risiko telah diputuskan, atau tidak ada temuan yang cocok dengan filter."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Master Queue Rail */}
          <aside className="xl:col-span-4 xl:sticky xl:top-[72px] surface-panel overflow-hidden">
            <div className="px-3.5 py-2.5 border-b border-line bg-panel-subtle flex items-center justify-between text-[11.5px] font-mono text-ink-3">
              <span>{items.length} KANDIDAT</span>
              <span>SKOR</span>
            </div>
            <ul className="divide-y divide-line max-h-[calc(100dvh-210px)] overflow-y-auto">
              {items.map((dom) => {
                const active = dom.id === selectedId;
                return (
                  <li key={dom.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(dom.id)}
                      className={cn(
                        "relative w-full text-left px-3.5 py-3 transition-colors cursor-pointer",
                        active ? "bg-panel-raised" : "hover:bg-panel-raised/50",
                      )}
                    >
                      {active && (
                        <span
                          className="absolute left-0 top-0 bottom-0 w-[2px] bg-brand"
                          aria-hidden="true"
                        />
                      )}
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[13px] font-medium text-ink truncate">
                          {dom.host_display}
                        </span>
                        <ScoreMeter score={dom.risk_score} className="shrink-0" />
                      </div>
                      <div className="flex items-center justify-between gap-2 mt-1.5 text-xs">
                        <span className="text-ink-2 truncate">{categoryLabel(dom.category)}</span>
                        <VerdictTag variant={verdictBadgeVariant(dom.verdict)}>
                          {verdictLabel(dom.verdict)}
                        </VerdictTag>
                      </div>
                      {dom.cluster_id && (
                        <p className="font-mono text-[11px] text-ink-3 mt-1">
                          Klaster #{dom.cluster_id} · prioritas {dom.review_priority}
                        </p>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          </aside>

          {/* Right Detail & Triage Decision Workspace */}
          <div className="xl:col-span-8 space-y-5">
            {detailQ.isLoading ? (
              <DataStateBox
                state="loading"
                title="Memuat berkas domain..."
                message="Mengambil snapshot, kutipan indikator, dan identifier publik."
              />
            ) : detailQ.data ? (
              <>
                {canReview && (
                  <section className="surface-panel p-4 space-y-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-line">
                      <div>
                        <p className="eyebrow">KEPUTUSAN ANALIS</p>
                        <p className="text-xs text-ink-2 mt-0.5">
                          Tercatat permanen pada log audit sebelum pembuatan paket laporan.
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="default"
                          shortcut="A"
                          disabled={isSubmitting}
                          onClick={() => reviewMutation.mutate("confirm")}
                        >
                          <Check className="w-3.5 h-3.5" />
                          <span>Konfirmasi</span>
                        </Button>
                        <Button
                          variant="secondary"
                          disabled={isSubmitting}
                          onClick={() => confirmAndReportMutation.mutate(undefined)}
                        >
                          <FilePlus2 className="w-3.5 h-3.5" />
                          <span>
                            {confirmAndReportMutation.isPending
                              ? "Membuat paket..."
                              : "Konfirmasi & buat laporan"}
                          </span>
                        </Button>
                        <Button
                          variant="danger"
                          shortcut="R"
                          disabled={isSubmitting}
                          onClick={() => reviewMutation.mutate("reject")}
                        >
                          <X className="w-3.5 h-3.5" />
                          <span>Tolak / FP</span>
                        </Button>
                        <Button
                          variant="outline"
                          disabled={isSubmitting}
                          onClick={() => reviewMutation.mutate("need_info")}
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Fetch ulang</span>
                        </Button>
                        <Button
                          variant="ghost"
                          onClick={() => {
                            const idx = items.findIndex((i) => i.id === selectedId);
                            const next = items[(idx + 1) % items.length];
                            if (next) setSelectedId(next.id);
                          }}
                        >
                          <SkipForward className="w-3.5 h-3.5" />
                          <span>Lewati</span>
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <Label htmlFor="rev-notes">Catatan tinjauan (opsional)</Label>
                        <Textarea
                          id="rev-notes"
                          className="min-h-[64px]"
                          placeholder="Alasan konfirmasi atau penolakan..."
                          value={notes}
                          onChange={(e) => setNotes(e.target.value)}
                        />
                      </div>
                      <div className="space-y-3">
                        <div>
                          <Label htmlFor="rev-cat">Koreksi kategori</Label>
                          <Select
                            id="rev-cat"
                            value={correctedCat}
                            onValueChange={setCorrectedCat}
                            options={RQ_CORRECTION_CATS}
                            ariaLabel="Koreksi kategori"
                          />
                        </div>
                        <label className="flex items-center gap-2 text-xs text-ink-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={addAllowlist}
                            onChange={(e) => setAddAllowlist(e.target.checked)}
                            className="h-3.5 w-3.5 accent-brand"
                          />
                          Tambahkan ke allowlist resmi jika ditolak
                        </label>
                      </div>
                    </div>

                    <div className="pt-3 border-t border-line space-y-2.5">
                      <div className="flex flex-wrap items-end gap-2.5">
                        <div className="w-full sm:w-64">
                          <Label htmlFor="rq-report-channel">Kanal untuk &ldquo;Konfirmasi &amp; buat laporan&rdquo;</Label>
                          <Select
                            id="rq-report-channel"
                            value={channel}
                            onValueChange={setChannel}
                            options={channelOptions}
                            ariaLabel="Kanal paket laporan"
                          />
                        </div>
                        {editableReports.length > 0 && (
                          <>
                            <div className="w-full sm:w-60">
                              <Label htmlFor="rq-add-draft">Atau masukkan ke draft yang ada</Label>
                              <Select
                                id="rq-add-draft"
                                value={targetDraftId}
                                onValueChange={setTargetDraftId}
                                options={editableReports.map((r) => ({
                                  value: String(r.id),
                                  label: `${r.report_no} (${r.item_count} situs)`,
                                }))}
                                ariaLabel="Pilih draft laporan yang ada"
                              />
                            </div>
                            <Button
                              type="button"
                              variant="outline"
                              disabled={!targetDraftId || isSubmitting}
                              onClick={() => confirmAndReportMutation.mutate(Number(targetDraftId))}
                            >
                              <FilePlus2 className="w-3.5 h-3.5" />
                              <span>Konfirmasi &amp; tambah ke draft</span>
                            </Button>
                          </>
                        )}
                      </div>
                      {showInstitutionalGuardrail && (
                        <NoticeBanner tone="suspected">
                          Domain institusi resmi (
                          {detailQ.data.domain.institution_kind
                            ? `.${detailQ.data.domain.institution_kind}`
                            : "CSIRT"}
                          ) — disarankan memakai kanal{" "}
                          <strong>Notifikasi Insiden CSIRT / Pengelola IT</strong> agar root domain
                          tidak ikut diblokir.
                        </NoticeBanner>
                      )}
                    </div>

                    {detailQ.data.domain.cluster_id && (
                      <div className="pt-2 border-t border-line flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs text-ink-2">
                          Domain ini terhubung dalam{" "}
                          <strong className="font-mono text-ink">
                            Klaster #{detailQ.data.domain.cluster_id}
                          </strong>
                        </span>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={bulkClusterMutation.isPending}
                          onClick={() =>
                            bulkClusterMutation.mutate({
                              clusterId: detailQ.data!.domain.cluster_id!,
                              decision: "confirm",
                            })
                          }
                        >
                          Konfirmasi seluruh klaster #{detailQ.data.domain.cluster_id}
                        </Button>
                      </div>
                    )}
                  </section>
                )}

                <EvidenceCard detail={detailQ.data} userRole={userRole} />
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
