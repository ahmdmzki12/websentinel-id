import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Camera, Code2, Download, ExternalLink, EyeOff, Landmark, Monitor, Smartphone, X } from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  CloakingSummary,
  CtaLink,
  DomainDetailResponse,
  Reason,
  SnapshotRow,
  UserRole,
} from "@/api/types";
import { Button } from "@/components/ui/button";
import {
  Input,
  NoticeBanner,
  ScoreMeter,
  SegmentedControl,
  StatusDot,
  VerdictTag,
} from "@/components/ui/primitives";
import {
  categoryLabel,
  formatWib,
  livenessLabel,
  livenessTone,
  statusLabel,
  statusTone,
  verdictBadgeVariant,
  verdictLabel,
} from "@/lib/utils";

function verificationText(r: Reason): string {
  const parts: string[] = [];
  if (r.verified_in_snapshot) {
    parts.push("Terverifikasi");
    if (r.line_number) {
      parts.push(`Baris #${r.line_number}`);
    } else if (r.char_offset !== undefined && r.char_offset !== null) {
      parts.push(`Offset #${r.char_offset}`);
    }
    if (r.dom_selector) {
      parts.push(r.dom_selector);
    }
  } else {
    parts.push("Metadata / heuristik");
  }
  return parts.join(" · ");
}

function renderHighlightedLine(lineText: string, needle: string): React.ReactNode {
  const cleanNeedle = needle.trim();
  if (!cleanNeedle || cleanNeedle.length < 3) {
    return lineText;
  }
  const lowerLine = lineText.toLowerCase();
  const candidates = [cleanNeedle];
  const words = cleanNeedle.split(/\s+/);
  if (words.length >= 4) {
    candidates.push(words.slice(0, 4).join(" "));
    candidates.push(words.slice(-4).join(" "));
  }
  for (const cand of candidates) {
    const lc = cand.toLowerCase();
    const idx = lowerLine.indexOf(lc);
    if (idx !== -1) {
      const before = lineText.slice(0, idx);
      const match = lineText.slice(idx, idx + cand.length);
      const after = lineText.slice(idx + cand.length);
      return (
        <>
          {before}
          <mark className="bg-v-suspected-bg text-ink font-semibold px-0.5 rounded-[2px] border border-v-suspected-border">
            {match}
          </mark>
          {after}
        </>
      );
    }
  }
  return lineText;
}

function RawHtmlInspector({
  snapshotId,
  expectedSha,
  focusLine,
  focusExcerpt,
  onClose,
}: {
  snapshotId: number;
  expectedSha?: string | null;
  focusLine: number | null;
  focusExcerpt: string;
  onClose: () => void;
}) {
  const [filterText, setFilterText] = useState("");
  const [showAllLines, setShowAllLines] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const htmlQ = useQuery({
    queryKey: ["snapshot-raw-html", snapshotId],
    queryFn: async () => {
      const res = await fetch(`/api/snapshots/${snapshotId}/html`, { credentials: "include" });
      if (!res.ok) {
        throw new Error(`Gagal memuat HTML mentah (HTTP ${res.status})`);
      }
      const headerSha = res.headers.get("x-evidence-sha256");
      const text = await res.text();
      return { text, headerSha };
    },
  });

  const lines = useMemo(() => {
    if (!htmlQ.data?.text) return [];
    return htmlQ.data.text.split(/\r?\n/);
  }, [htmlQ.data?.text]);

  const effectiveSearch = filterText.trim() || focusExcerpt.trim();

  const displayedLines = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (q) {
      return lines
        .map((text, idx) => ({ num: idx + 1, text }))
        .filter((item) => item.text.toLowerCase().includes(q))
        .slice(0, 350);
    }
    if (showAllLines || lines.length <= 450) {
      return lines.map((text, idx) => ({ num: idx + 1, text }));
    }
    if (focusLine && focusLine > 200) {
      const start = Math.max(0, focusLine - 120);
      const end = Math.min(lines.length, focusLine + 160);
      return lines.slice(start, end).map((text, idx) => ({ num: start + idx + 1, text }));
    }
    return lines.slice(0, 350).map((text, idx) => ({ num: idx + 1, text }));
  }, [lines, filterText, showAllLines, focusLine]);

  useEffect(() => {
    if (!htmlQ.isSuccess || !focusLine) return;
    const targetEl = containerRef.current?.querySelector(`[data-line="${focusLine}"]`);
    if (targetEl instanceof HTMLElement) {
      targetEl.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }, [htmlQ.isSuccess, focusLine, focusExcerpt]);

  return (
    <div className="surface-subtle p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <p className="text-xs font-semibold text-ink">
            Inspektor HTML mentah (Snapshot #{snapshotId})
          </p>
          <p className="text-[11px] font-mono text-ink-3 break-all mt-0.5">
            SHA-256: {htmlQ.data?.headerSha || expectedSha || "-"}
            {lines.length > 0 ? ` · ${lines.length} baris` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Button variant="outline" size="sm" asChild>
            <a href={`/api/snapshots/${snapshotId}/html`} download={`snapshot-${snapshotId}.html`}>
              <Download className="w-3.5 h-3.5" />
              <span>Unduh .html</span>
            </a>
          </Button>
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Tutup inspektor">
            <X className="w-3.5 h-3.5" />
          </Button>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row gap-2">
        <Input
          value={filterText}
          onChange={(e) => setFilterText(e.target.value)}
          placeholder="Cari teks atau URL di kode sumber HTML..."
          aria-label="Cari di kode sumber HTML mentah"
        />
        {lines.length > 450 && !filterText.trim() && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setShowAllLines((v) => !v)}
            className="shrink-0"
          >
            {showAllLines ? "Ringkas" : `Semua (${lines.length} baris)`}
          </Button>
        )}
      </div>

      {htmlQ.isLoading && (
        <p className="text-xs font-mono text-ink-2 py-3">Memuat berkas HTML mentah...</p>
      )}
      {htmlQ.isError && (
        <p className="text-xs text-v-likely py-2">
          {htmlQ.error instanceof Error ? htmlQ.error.message : "Gagal memuat HTML mentah."}
        </p>
      )}
      {htmlQ.isSuccess && (
        <div
          ref={containerRef}
          className="max-h-[420px] overflow-auto rounded-[6px] border border-line bg-canvas font-mono text-[11.5px] leading-relaxed"
        >
          {displayedLines.length > 0 ? (
            displayedLines.map((row) => {
              const isFocus = focusLine === row.num;
              return (
                <div
                  key={row.num}
                  data-line={row.num}
                  className={
                    isFocus
                      ? "flex gap-3 px-3 py-1 bg-v-suspected-bg border-l-2 border-l-brand"
                      : "flex gap-3 px-3 py-0.5 hover:bg-panel-raised/60 border-b border-line/50 last:border-0"
                  }
                >
                  <span className="select-none shrink-0 w-10 text-right text-ink-3 tabular-nums">
                    {row.num}
                  </span>
                  <span className="whitespace-pre-wrap break-all text-ink">
                    {isFocus || filterText.trim()
                      ? renderHighlightedLine(row.text, effectiveSearch)
                      : row.text}
                  </span>
                </div>
              );
            })
          ) : (
            <p className="p-3 text-ink-3">Tidak ada baris yang cocok.</p>
          )}
        </div>
      )}
    </div>
  );
}

type DossierTab = "all" | "indicators" | "visual" | "entities";

export function EvidenceCard({
  detail,
  userRole,
  compact = false,
}: {
  detail: DomainDetailResponse;
  userRole: UserRole;
  compact?: boolean;
}) {
  const {
    domain,
    latest_analysis: analysis,
    latest_snapshot: snap,
    intel,
    entities,
    reviews,
    cta_links: ctaLinks = [],
  } = detail;

  const qc = useQueryClient();
  const canCapture = userRole === "admin" || userRole === "reviewer";

  const [sectionTab, setSectionTab] = useState<DossierTab>("all");
  const [shotNonce, setShotNonce] = useState(0);
  const [shotFeedback, setShotFeedback] = useState<{ kind: "ok" | "err"; msg: string } | null>(
    null,
  );
  const [cloakFeedback, setCloakFeedback] = useState<{ kind: "ok" | "err"; msg: string } | null>(
    null,
  );
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [inspectorSnapshotId, setInspectorSnapshotId] = useState<number | null>(null);
  const [focusLine, setFocusLine] = useState<number | null>(null);
  const [focusExcerpt, setFocusExcerpt] = useState("");
  const inspectorAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setInspectorOpen(false);
    setInspectorSnapshotId(null);
    setFocusLine(null);
    setFocusExcerpt("");
    setShotFeedback(null);
    setCloakFeedback(null);
  }, [domain.id]);

  const cloakingProbeMutation = useMutation({
    mutationFn: () =>
      apiFetch<CloakingSummary>(`/api/domains/${domain.id}/cloaking-probe`, {
        method: "POST",
      }),
    onSuccess: (summary) => {
      setCloakFeedback({
        kind: "ok",
        msg: summary.is_cloaked
          ? `Cloaking terdeteksi (${summary.trigger_reasons.join(", ")}) — snapshot Mobile+Google Referer dipromosikan sebagai bukti utama.`
          : "Uji cloaking selesai: respons Desktop dan Mobile+Google Referer konsisten.",
      });
      qc.invalidateQueries({ queryKey: ["domain-detail", String(domain.id)] });
      qc.invalidateQueries({ queryKey: ["domain-detail", domain.id] });
      qc.invalidateQueries({ queryKey: ["domain-snapshots", String(domain.id)] });
      qc.invalidateQueries({ queryKey: ["domains"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e: Error) => {
      setCloakFeedback({ kind: "err", msg: `Uji cloaking gagal: ${e.message}` });
    },
  });

  const screenshotMutation = useMutation({
    mutationFn: () =>
      apiFetch<SnapshotRow>(`/api/domains/${domain.id}/screenshot`, {
        method: "POST",
      }),
    onSuccess: (updatedSnap) => {
      setShotNonce((n) => n + 1);
      setShotFeedback({
        kind: "ok",
        msg: `Tangkapan layar tersimpan (SHA-256: ${updatedSnap.screenshot_sha256_hex?.slice(0, 12) ?? "-"}...).`,
      });
      qc.invalidateQueries({ queryKey: ["domain-detail", String(domain.id)] });
      qc.invalidateQueries({ queryKey: ["domain-detail", domain.id] });
      qc.invalidateQueries({ queryKey: ["domain-snapshots", String(domain.id)] });
    },
    onError: (e: Error) => {
      setShotFeedback({ kind: "err", msg: `Gagal mengambil tangkapan layar: ${e.message}` });
    },
  });

  const openHtmlAt = (
    line: number | null | undefined,
    excerpt: string,
    overrideSnapshotId?: number | null,
  ) => {
    setSectionTab((t) => (t === "indicators" || t === "entities" ? "all" : t));
    setInspectorSnapshotId(overrideSnapshotId ?? snap?.id ?? null);
    setFocusLine(line ?? null);
    setFocusExcerpt(excerpt);
    setInspectorOpen(true);
    setTimeout(() => {
      inspectorAnchorRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 60);
  };

  const cloak = domain.cloaking_summary ?? null;
  const activeInspectorSnapId = inspectorSnapshotId ?? snap?.id ?? null;

  const showIndicators = sectionTab === "all" || sectionTab === "indicators";
  const showVisual = sectionTab === "all" || sectionTab === "visual";
  const showEntities = sectionTab === "all" || sectionTab === "entities";

  return (
    <div className="space-y-5">
      {/* Dossier Summary Header */}
      <section className="surface-panel p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="eyebrow">KASUS #{domain.id}</span>
              <span className="text-ink-3">·</span>
              <span className="text-ink-2">
                {domain.is_shared_host ? "Shared host" : "Registrable domain"}
              </span>
              <span className="text-ink-3">·</span>
              <span className="text-ink-2">{categoryLabel(domain.category)}</span>
            </div>
            <h2 className="text-xl sm:text-[22px] font-mono font-semibold break-all tracking-[-0.02em] text-ink flex flex-wrap items-center gap-2">
              <span>{domain.host_display}</span>
              {domain.is_cloaked && (
                <span className="font-mono text-[11px] font-semibold text-v-suspected bg-v-suspected-bg border border-v-suspected-border rounded-[4px] px-1.5 py-0.5">
                  CLOAKING
                </span>
              )}
              {domain.is_institutional && (
                <span className="font-mono text-[11px] font-semibold text-v-info bg-v-info-bg border border-v-info-border rounded-[4px] px-1.5 py-0.5">
                  INSTITUSI {domain.institution_kind ? `.${domain.institution_kind}` : ""}
                </span>
              )}
            </h2>
            {detail.latest_url && (
              <p className="text-xs font-mono text-brand break-all">{detail.latest_url.url}</p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <ScoreMeter score={domain.risk_score} showDenominator />
            <VerdictTag variant={verdictBadgeVariant(domain.verdict)}>
              {verdictLabel(domain.verdict)}
            </VerdictTag>
          </div>
        </div>

        {/* Hairline Metadata Bar */}
        <dl className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-3.5 border-t border-line text-xs">
          <div>
            <dt className="text-ink-3">Status</dt>
            <dd className="mt-1">
              <StatusDot tone={statusTone(domain.status)} label={statusLabel(domain.status)} />
            </dd>
          </div>
          <div>
            <dt className="text-ink-3">Liveness</dt>
            <dd className="mt-1">
              <StatusDot tone={livenessTone(domain.liveness)} label={livenessLabel(domain.liveness)} />
            </dd>
          </div>
          <div>
            <dt className="text-ink-3">Korroborasi</dt>
            <dd className="font-mono font-medium text-ink mt-1">
              {domain.sources_count} sumber · prio {domain.review_priority}
            </dd>
          </div>
          <div>
            <dt className="text-ink-3">Klaster</dt>
            <dd className="mt-1">
              {domain.cluster_id ? (
                <Link
                  to={`/clusters?selected=${domain.cluster_id}`}
                  className="font-mono font-medium text-brand hover:underline"
                >
                  Klaster #{domain.cluster_id}
                </Link>
              ) : (
                <span className="text-ink-2">Tunggal</span>
              )}
            </dd>
          </div>
          <div>
            <dt className="text-ink-3">Terakhir diperiksa</dt>
            <dd className="font-mono text-ink-2 mt-1">
              {formatWib(domain.last_fetched_at || domain.last_seen_at)}
            </dd>
          </div>
        </dl>

        {domain.is_institutional && (
          <NoticeBanner tone="info">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Landmark className="w-3.5 h-3.5 shrink-0" />
              Mode Insiden Institusi ({domain.institution_kind ? `.${domain.institution_kind}` : "CSIRT"}):
            </span>{" "}
            Indikasi injeksi subpath pada domain resmi. Jangan ajukan pemblokiran root domain —
            gunakan kanal <strong>Notifikasi Insiden CSIRT / Pengelola IT</strong> untuk pembersihan
            subpath.
          </NoticeBanner>
        )}

        {analysis?.summary && (
          <div className="surface-subtle border-l-2 border-l-brand px-4 py-3 space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="eyebrow">
                RINGKASAN ({analysis.llm_used ? `LLM ${analysis.llm_model}` : "HEURISTIK"})
              </span>
              {analysis.needs_attention && (
                <VerdictTag variant="likely">Perlu perhatian manusia</VerdictTag>
              )}
            </div>
            <p className="text-[13.5px] leading-relaxed text-ink">{analysis.summary}</p>
            {analysis.fallback_reason && (
              <p className="text-xs font-mono text-ink-3 pt-1">
                Fallback: {analysis.fallback_reason}
              </p>
            )}
          </div>
        )}
      </section>

      {/* Dual-Profile Cloaking Comparison (Desktop vs Mobile + Google Referer) */}
      <section className="surface-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="eyebrow">PERBANDINGAN CLOAKING (DESKTOP VS MOBILE + GOOGLE REF)</span>
            {cloak ? (
              <StatusDot
                tone={cloak.is_cloaked ? "suspected" : "clear"}
                label={cloak.is_cloaked ? "Cloaking terdeteksi" : "Respons konsisten"}
              />
            ) : (
              <StatusDot tone="neutral" label="Belum diuji" />
            )}
          </div>
          {canCapture && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={cloakingProbeMutation.isPending}
              onClick={() => cloakingProbeMutation.mutate()}
            >
              <EyeOff className="w-3.5 h-3.5" />
              <span>{cloakingProbeMutation.isPending ? "Menguji..." : "Uji cloaking"}</span>
            </Button>
          )}
        </div>

        <div className="p-4 space-y-3">
          {cloakFeedback && (
            <NoticeBanner
              tone={cloakFeedback.kind === "err" ? "likely" : "clear"}
              onDismiss={() => setCloakFeedback(null)}
            >
              {cloakFeedback.msg}
            </NoticeBanner>
          )}

          {cloak ? (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 border border-line rounded-[6px] divide-y md:divide-y-0 md:divide-x divide-line overflow-hidden text-xs">
                <div className="p-3.5 bg-panel-subtle space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                      <Monitor className="w-3.5 h-3.5 text-ink-3" />
                      Profil Desktop (langsung)
                    </span>
                    <span className="font-mono text-ink-2">
                      HTTP {cloak.desktop_http_status ?? "-"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-ink-2">
                    <span>Skor heuristik</span>
                    <span className="font-mono font-semibold text-ink tabular-nums">
                      {cloak.desktop_score ?? "-"}/100
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-ink-3 break-all">
                    {cloak.desktop_final_url || "-"}
                  </p>
                  {cloak.desktop_snapshot_id && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => openHtmlAt(null, "", cloak.desktop_snapshot_id)}
                    >
                      <Code2 className="w-3.5 h-3.5" />
                      <span>HTML Desktop #{cloak.desktop_snapshot_id}</span>
                    </Button>
                  )}
                </div>

                <div
                  className={
                    cloak.is_cloaked
                      ? "p-3.5 bg-v-suspected-bg/35 space-y-2"
                      : "p-3.5 bg-panel-subtle space-y-2"
                  }
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                      <Smartphone className="w-3.5 h-3.5 text-ink-3" />
                      Profil Mobile + Google Referer
                    </span>
                    <span className="font-mono text-ink-2">
                      HTTP {cloak.mobile_http_status ?? "-"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-ink-2">
                    <span>Skor heuristik</span>
                    <span
                      className={
                        cloak.is_cloaked
                          ? "font-mono font-semibold text-v-likely tabular-nums"
                          : "font-mono font-semibold text-ink tabular-nums"
                      }
                    >
                      {cloak.mobile_score ?? "-"}/100
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-ink-3 break-all">
                    {cloak.mobile_final_url || "-"}
                  </p>
                  {cloak.mobile_snapshot_id && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => openHtmlAt(null, "", cloak.mobile_snapshot_id)}
                    >
                      <Code2 className="w-3.5 h-3.5" />
                      <span>HTML Mobile #{cloak.mobile_snapshot_id}</span>
                    </Button>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] font-mono text-ink-3">
                <span>
                  SimHash dist: {cloak.simhash_distance ?? "-"}
                  {cloak.trigger_reasons.length > 0
                    ? ` · Pemicu: ${cloak.trigger_reasons.join(", ")}`
                    : ""}
                </span>
                <span>Diperiksa: {formatWib(cloak.checked_at)}</span>
              </div>
            </>
          ) : (
            <p className="text-xs text-ink-2">
              Belum ada perbandingan dua profil untuk domain ini.
              {canCapture &&
                ' Tekan "Uji cloaking" untuk mengambil halaman secara pasif dengan profil Desktop langsung dan Android Mobile + Referer Google.'}
            </p>
          )}
        </div>
      </section>

      {/* Dossier Section Filter */}
      <div className="flex items-center justify-between gap-2">
        <SegmentedControl
          value={sectionTab}
          onChange={setSectionTab}
          ariaLabel="Bagian berkas bukti"
          options={[
            { value: "all", label: "Semua berkas" },
            { value: "indicators", label: "Indikator", count: analysis?.reasons?.length ?? 0 },
            { value: "visual", label: "Visual & HTML" },
            { value: "entities", label: "Entitas & CTA", count: entities.length + ctaLinks.length },
          ]}
        />
      </div>

      {/* 1. Forensic Indicators & Citations */}
      {showIndicators && (
        <section className="surface-panel overflow-hidden">
          <div className="px-4 py-3 border-b border-line flex items-center justify-between">
            <span className="eyebrow">
              INDIKATOR &amp; KUTIPAN TERVERIFIKASI ({analysis?.reasons?.length ?? 0})
            </span>
          </div>
          <div className="divide-y divide-line">
            {analysis && Array.isArray(analysis.reasons) && analysis.reasons.length > 0 ? (
              analysis.reasons.map((r, idx) => (
                <div key={`${r.signal}-${idx}`} className="p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="font-mono font-semibold text-ink break-all">{r.signal}</span>
                      <span className="text-ink-3">·</span>
                      <span className="font-mono text-[11px] text-ink-2">
                        {verificationText(r)}
                      </span>
                      <span className="text-ink-3">·</span>
                      <span className="text-ink-3">
                        {r.source === "llm" ? "LLM" : "Heuristik"}
                      </span>
                    </div>
                    <span
                      className={
                        r.weight >= 0
                          ? "font-mono text-xs font-semibold tabular-nums text-v-likely"
                          : "font-mono text-xs font-semibold tabular-nums text-v-clear"
                      }
                    >
                      {r.weight >= 0 ? `+${r.weight}` : r.weight}
                    </span>
                  </div>
                  <blockquote className="text-xs font-mono text-ink bg-panel-subtle rounded-[6px] border border-line px-3 py-2 break-words">
                    &ldquo;{r.excerpt}&rdquo;
                  </blockquote>
                  {snap?.html_object_key && r.verified_in_snapshot && (
                    <div className="flex justify-end">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => openHtmlAt(r.line_number, r.excerpt)}
                      >
                        <Code2 className="w-3.5 h-3.5" />
                        <span>
                          {r.line_number
                            ? `Lihat baris #${r.line_number} di HTML`
                            : "Cari di HTML mentah"}
                        </span>
                      </Button>
                    </div>
                  )}
                </div>
              ))
            ) : (
              <p className="p-4 text-[13px] text-ink-2">
                Belum ada indikator alasan tercatat untuk snapshot ini.
              </p>
            )}
          </div>
        </section>
      )}

      {/* 2. Visual Screenshot, Raw HTML Inspector & Hash Integrity */}
      {showVisual && (
        <section ref={inspectorAnchorRef} className="surface-panel overflow-hidden">
          <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
            <span className="eyebrow">BUKTI VISUAL, KODE SUMBER &amp; HASH SHA-256</span>
            {snap && (
              <div className="flex flex-wrap items-center gap-1.5">
                {snap.html_object_key && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      if (inspectorOpen && activeInspectorSnapId === snap.id) {
                        setInspectorOpen(false);
                      } else {
                        setInspectorSnapshotId(snap.id);
                        setInspectorOpen(true);
                      }
                    }}
                  >
                    <Code2 className="w-3.5 h-3.5" />
                    <span>{inspectorOpen ? "Tutup HTML" : "Inspeksi HTML"}</span>
                  </Button>
                )}
                {canCapture && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={screenshotMutation.isPending}
                    onClick={() => screenshotMutation.mutate()}
                  >
                    <Camera className="w-3.5 h-3.5" />
                    <span>
                      {screenshotMutation.isPending
                        ? "Memotret..."
                        : snap.screenshot_object_key
                          ? "Perbarui screenshot"
                          : "Ambil screenshot"}
                    </span>
                  </Button>
                )}
              </div>
            )}
          </div>

          <div className="p-4 space-y-4">
            {shotFeedback && (
              <NoticeBanner
                tone={shotFeedback.kind === "err" ? "likely" : "clear"}
                onDismiss={() => setShotFeedback(null)}
              >
                {shotFeedback.msg}
              </NoticeBanner>
            )}

            {snap ? (
              <>
                {snap.screenshot_object_key ? (
                  <figure className="rounded-[8px] border border-line overflow-hidden bg-canvas">
                    <img
                      src={`/api/snapshots/${snap.id}/screenshot?v=${shotNonce}`}
                      alt={`Tangkapan layar bukti halaman ${domain.host_display}`}
                      className="w-full h-auto block max-h-[520px] object-contain mx-auto"
                    />
                    <figcaption className="px-3.5 py-2 border-t border-line bg-panel-subtle flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-ink-3">
                      <span className="break-all">
                        SHA-256: {snap.screenshot_sha256_hex || "-"}
                      </span>
                      <span className="shrink-0">Snapshot #{snap.id}</span>
                    </figcaption>
                  </figure>
                ) : (
                  <div className="surface-subtle p-4 text-xs text-ink-2">
                    Belum ada tangkapan layar browser untuk snapshot #{snap.id} ({snap.method}, HTTP{" "}
                    {snap.http_status ?? "-"}).
                    {canCapture && ' Klik "Ambil screenshot" di atas untuk memotret halaman.'}
                  </div>
                )}

                {inspectorOpen && activeInspectorSnapId && (
                  <RawHtmlInspector
                    snapshotId={activeInspectorSnapId}
                    expectedSha={activeInspectorSnapId === snap.id ? snap.html_sha256_hex : null}
                    focusLine={focusLine}
                    focusExcerpt={focusExcerpt}
                    onClose={() => setInspectorOpen(false)}
                  />
                )}

                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 pt-2 border-t border-line text-xs">
                  <div className="sm:col-span-2">
                    <dt className="text-ink-3">URL snapshot #{snap.id}</dt>
                    <dd className="font-mono text-ink break-all mt-0.5">
                      {snap.requested_url}
                      {snap.final_url && snap.final_url !== snap.requested_url
                        ? ` -> ${snap.final_url}`
                        : ""}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-ink-3">Waktu pengambilan (WIB)</dt>
                    <dd className="font-mono text-ink mt-0.5">{formatWib(snap.fetched_at)}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-3">Judul halaman</dt>
                    <dd className="text-ink mt-0.5 break-words">{snap.title || "-"}</dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-ink-3">SHA-256 HTML mentah</dt>
                    <dd className="font-mono text-[11px] text-ink-2 break-all mt-0.5">
                      {snap.html_sha256_hex || "-"}
                    </dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-ink-3">SHA-256 teks ekstraksi</dt>
                    <dd className="font-mono text-[11px] text-ink-2 break-all mt-0.5">
                      {snap.text_sha256_hex || "-"}
                    </dd>
                  </div>
                </dl>

                {!compact && (intel || snap.dns || snap.tls) && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3.5 border-t border-line text-xs">
                    <div className="space-y-1">
                      <p className="eyebrow">DOMAIN &amp; RDAP</p>
                      <p className="text-ink-2">Registrar: {intel?.registrar || "-"}</p>
                      <p className="text-ink-2">Terdaftar: {formatWib(intel?.registered_at)}</p>
                      <p className="font-mono text-ink-2">DNS A: {snap.dns?.a?.join(", ") || "-"}</p>
                    </div>
                    <div className="space-y-1">
                      <p className="eyebrow">TLS &amp; NAMESERVER</p>
                      <p className="text-ink-2 break-words">Issuer: {snap.tls?.issuer || "-"}</p>
                      <p className="font-mono text-ink-2 break-words">
                        NS: {(intel?.nameservers || snap.dns?.ns || []).join(", ") || "-"}
                      </p>
                    </div>
                  </div>
                )}
              </>
            ) : (
              <p className="text-[13px] text-ink-2">
                Snapshot bukti belum tersedia untuk domain ini.
              </p>
            )}
          </div>
        </section>
      )}

      {/* 3. Public Entities & CTA Links */}
      {showEntities && (
        <div className="space-y-5">
          <section className="surface-panel overflow-hidden">
            <div className="px-4 py-3 border-b border-line">
              <span className="eyebrow">IDENTIFIER PUBLIK SITUS ({entities.length})</span>
            </div>
            {entities.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-ink-3">
                      <th className="py-2 pl-4 pr-3 font-medium">Jenis</th>
                      <th className="py-2 px-3 font-medium">Penyedia</th>
                      <th className="py-2 px-3 font-medium">Nilai publik</th>
                      <th className="py-2 px-3 font-medium">Kekuatan</th>
                      <th className="py-2 pl-3 pr-4 font-medium text-right">Domain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {entities.map((e) => (
                      <tr key={e.id} className="h-9 hover:bg-panel-raised/60">
                        <td className="py-2 pl-4 pr-3 font-mono text-ink-3">{e.kind}</td>
                        <td className="py-2 px-3 text-ink">{e.provider || "-"}</td>
                        <td className="py-2 px-3 font-mono font-medium text-brand break-all">
                          {e.value}
                        </td>
                        <td className="py-2 px-3 text-ink-2">
                          {e.strength === 2 ? "Kuat (klaster)" : e.strength === 1 ? "Menengah" : "Lemah"}
                        </td>
                        <td className="py-2 pl-3 pr-4 font-mono tabular-nums text-right text-ink">
                          {e.domain_count}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="p-4 text-[13px] text-ink-2">
                Tidak ditemukan rekening bank, e-wallet, atau kontak publik yang lolos validasi.
              </p>
            )}
          </section>

          <section className="surface-panel overflow-hidden">
            <div className="px-4 py-3 border-b border-line">
              <span className="eyebrow">TAUTAN CTA &amp; STRUKTUR DOM ({ctaLinks.length})</span>
            </div>
            {ctaLinks.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-line bg-panel-subtle text-ink-3">
                      <th className="py-2 pl-4 pr-3 font-medium">Aksi</th>
                      <th className="py-2 px-3 font-medium">Teks tautan</th>
                      <th className="py-2 px-3 font-medium">URL tujuan</th>
                      <th className="py-2 pl-3 pr-4 font-medium text-right">Sumber</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {ctaLinks.map((c: CtaLink, i: number) => (
                      <tr key={`${c.resolved_url}-${i}`} className="h-9 hover:bg-panel-raised/60">
                        <td className="py-2 pl-4 pr-3 whitespace-nowrap">
                          <StatusDot
                            tone={c.is_external ? "suspected" : "neutral"}
                            label={c.category_hint}
                          />
                        </td>
                        <td className="py-2 px-3 font-medium text-ink max-w-[180px] truncate">
                          {c.anchor_text}
                        </td>
                        <td className="py-2 px-3 font-mono text-ink-2 break-all">
                          {c.resolved_url}
                        </td>
                        <td className="py-2 pl-3 pr-4 text-right whitespace-nowrap">
                          {snap?.html_object_key ? (
                            <button
                              type="button"
                              onClick={() => openHtmlAt(c.line_number, c.href)}
                              className="inline-flex items-center gap-1 font-mono text-xs text-brand hover:underline cursor-pointer"
                            >
                              <span>{c.line_number ? `#${c.line_number}` : "Lihat"}</span>
                              <ExternalLink className="w-3 h-3" />
                            </button>
                          ) : (
                            <span className="font-mono text-ink-3">
                              {c.line_number ? `#${c.line_number}` : "-"}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="p-4 text-[13px] text-ink-2">
                Tidak ditemukan tautan CTA aksi atau tautan eksternal pada snapshot HTML ini.
              </p>
            )}
          </section>
        </div>
      )}

      {/* 4. Audit History */}
      {!compact && reviews.length > 0 && (
        <section className="surface-panel overflow-hidden">
          <div className="px-4 py-3 border-b border-line">
            <span className="eyebrow">RIWAYAT KEPUTUSAN ANALIS ({reviews.length})</span>
          </div>
          <ul className="divide-y divide-line text-xs">
            {reviews.map((rev) => (
              <li key={rev.id} className="px-4 py-3 flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusDot
                      tone={
                        rev.decision === "confirm"
                          ? "clear"
                          : rev.decision === "reject"
                            ? "likely"
                            : "suspected"
                      }
                      label={
                        rev.decision === "confirm"
                          ? "Konfirmasi"
                          : rev.decision === "reject"
                            ? "Tolak"
                            : "Butuh info"
                      }
                    />
                    <span className="font-medium text-ink">{rev.reviewer_name}</span>
                    {rev.corrected_category && (
                      <span className="text-ink-3">
                        (koreksi: {categoryLabel(rev.corrected_category)})
                      </span>
                    )}
                  </div>
                  {rev.notes && <p className="text-ink-2">{rev.notes}</p>}
                </div>
                <span className="font-mono text-ink-3">{formatWib(rev.created_at)}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
