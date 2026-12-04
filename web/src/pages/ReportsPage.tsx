import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Download, Plus } from "lucide-react";
import { apiFetch } from "@/api/client";
import type {
  ChannelTemplate,
  DomainRow,
  ReportDetailResponse,
  ReportRow,
  UserRole,
} from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox, Dialog, DialogContent } from "@/components/ui/dialog";
import {
  Input,
  Label,
  NoticeBanner,
  PageHeader,
  StatusDot,
  Textarea,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import { cn, formatWib } from "@/lib/utils";

const NEXT_TRANSITIONS: Record<string, { to: string; label: string }[]> = {
  draft: [{ to: "ready", label: "Tandai siap kirim" }],
  ready: [
    { to: "submitted", label: "Tandai terkirim manual" },
    { to: "draft", label: "Kembalikan ke draft" },
  ],
  submitted: [
    { to: "acknowledged", label: "Tandai diterima kanal" },
    { to: "rejected", label: "Tandai ditolak kanal" },
    { to: "closed", label: "Tutup laporan" },
  ],
  acknowledged: [
    { to: "actioned", label: "Tandai ditindaklanjuti" },
    { to: "rejected", label: "Tandai ditolak" },
    { to: "closed", label: "Tutup laporan" },
  ],
  actioned: [{ to: "closed", label: "Tutup laporan" }],
  rejected: [{ to: "closed", label: "Tutup laporan" }],
};

function reportStatusLabel(status: string): string {
  switch (status) {
    case "draft":
      return "Draft";
    case "ready":
      return "Siap kirim";
    case "submitted":
      return "Terkirim";
    case "acknowledged":
      return "Diterima kanal";
    case "actioned":
      return "Ditindaklanjuti";
    case "rejected":
      return "Ditolak";
    case "closed":
      return "Selesai";
    default:
      return status;
  }
}

function reportStatusTone(status: string): "clear" | "likely" | "info" | "suspected" | "neutral" {
  switch (status) {
    case "submitted":
    case "acknowledged":
      return "info";
    case "actioned":
    case "closed":
      return "clear";
    case "rejected":
      return "likely";
    case "ready":
      return "suspected";
    default:
      return "neutral";
  }
}

function reportStepIndex(status: string): number {
  switch (status) {
    case "draft":
      return 0;
    case "ready":
      return 1;
    case "submitted":
    case "acknowledged":
      return 2;
    case "actioned":
    case "closed":
    case "rejected":
      return 3;
    default:
      return 0;
  }
}

function ReportStepper({ status }: { status: string }) {
  const steps = ["Draft", "Siap ekspor", "Terkirim", "Selesai"];
  const currentIdx = reportStepIndex(status);

  return (
    <ol
      className="grid grid-cols-2 sm:grid-cols-4 border border-line rounded-[6px] divide-y sm:divide-y-0 sm:divide-x divide-line overflow-hidden"
      aria-label="Tahap laporan"
    >
      {steps.map((label, idx) => {
        const done = idx < currentIdx || (idx === 3 && currentIdx === 3);
        const active = idx === currentIdx && !done;
        return (
          <li
            key={label}
            className={cn(
              "px-3 py-2 flex items-center gap-2 text-xs",
              active ? "bg-panel-raised" : "bg-panel-subtle",
            )}
          >
            <span
              className={cn(
                "flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[10.5px] font-semibold",
                done
                  ? "bg-v-clear text-white"
                  : active
                    ? "bg-brand text-white"
                    : "border border-line-strong text-ink-3",
              )}
            >
              {done ? <Check className="w-3 h-3" strokeWidth={2.5} /> : idx + 1}
            </span>
            <span className={cn("truncate", done || active ? "text-ink font-medium" : "text-ink-3")}>
              {label}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

export function ReportsPage({ userRole }: { userRole: UserRole }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [selectedId, setSelectedId] = useState<number | null>(
    Number(searchParams.get("selected")) || null,
  );
  const [createOpen, setCreateOpen] = useState(
    () => searchParams.get("create") === "1",
  );
  const [pickedDomainIds, setPickedDomainIds] = useState<number[]>([]);
  const [newChannel, setNewChannel] = useState("aduankonten_web");
  const [newTitle, setNewTitle] = useState("");

  const [editTitle, setEditTitle] = useState("");
  const [editSummary, setEditSummary] = useState("");
  const [editPayload, setEditPayload] = useState<Record<string, string>>({});
  const [externalRef, setExternalRef] = useState("");
  const [transitionNote, setTransitionNote] = useState("");
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; msg: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const qc = useQueryClient();
  const canReview = userRole === "admin" || userRole === "reviewer";

  const reportsQ = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<ReportRow[]>("/api/reports"),
  });

  const channelsQ = useQuery({
    queryKey: ["report-channels"],
    queryFn: () => apiFetch<ChannelTemplate[]>("/api/reports/channels"),
  });

  const confirmedDomainsQ = useQuery({
    queryKey: ["confirmed-domains"],
    queryFn: () => apiFetch<{ items: DomainRow[] }>("/api/domains?status=confirmed&limit=100"),
    enabled: createOpen,
  });

  const reports = reportsQ.data ?? [];

  useEffect(() => {
    if (reports.length > 0 && !selectedId) {
      setSelectedId(reports[0].id);
    }
  }, [reports, selectedId]);

  const detailQ = useQuery({
    queryKey: ["report-detail", selectedId],
    queryFn: () => apiFetch<ReportDetailResponse>(`/api/reports/${selectedId}`),
    enabled: selectedId !== null,
  });

  useEffect(() => {
    if (detailQ.data) {
      setEditTitle(detailQ.data.report.title);
      setEditSummary(detailQ.data.report.summary);
      setEditPayload(detailQ.data.report.payload || {});
      setExternalRef(detailQ.data.report.external_ref || "");
    }
  }, [detailQ.data]);

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<ReportRow>("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          domain_ids: pickedDomainIds,
          channel: newChannel,
          title: newTitle.trim() || null,
        }),
      }),
    onSuccess: (rep) => {
      setCreateOpen(false);
      setPickedDomainIds([]);
      setNewTitle("");
      setSelectedId(rep.id);
      setSearchParams({ selected: String(rep.id) });
      setFeedback({ kind: "ok", msg: `Draft laporan ${rep.report_no} berhasil dibuat.` });
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (e: Error) => setFeedback({ kind: "err", msg: e.message }),
  });

  const saveDraftMutation = useMutation({
    mutationFn: () =>
      apiFetch<ReportRow>(`/api/reports/${selectedId}`, {
        method: "PATCH",
        body: JSON.stringify({
          title: editTitle,
          summary: editSummary,
          payload: editPayload,
        }),
      }),
    onSuccess: () => {
      setFeedback({ kind: "ok", msg: "Perubahan draft laporan tersimpan." });
      qc.invalidateQueries({ queryKey: ["report-detail", selectedId] });
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (e: Error) => setFeedback({ kind: "err", msg: e.message }),
  });

  const transitionMutation = useMutation({
    mutationFn: (toStatus: string) =>
      apiFetch<ReportRow>(`/api/reports/${selectedId}/transition`, {
        method: "POST",
        body: JSON.stringify({
          to_status: toStatus,
          external_ref: externalRef.trim() || null,
          note: transitionNote.trim() || null,
        }),
      }),
    onSuccess: (rep) => {
      setTransitionNote("");
      setFeedback({
        kind: "ok",
        msg: `Status laporan berpindah ke ${reportStatusLabel(rep.status)}.`,
      });
      qc.invalidateQueries({ queryKey: ["report-detail", selectedId] });
      qc.invalidateQueries({ queryKey: ["reports"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e: Error) => setFeedback({ kind: "err", msg: e.message }),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={`BERKAS ADUAN RESMI · ${reports.length} LAPORAN`}
        title="Paket laporan kanal resmi"
        description="Susun draft bukti terstruktur, ekspor PDF/JSON/CSV, kirim manual ke kanal resmi, lalu catat nomor tiket tindak lanjutnya."
        actions={
          canReview ? (
            <Button variant="default" onClick={() => setCreateOpen(true)}>
              <Plus className="w-3.5 h-3.5" />
              <span>Buat draft laporan</span>
            </Button>
          ) : undefined
        }
      />

      {feedback && (
        <NoticeBanner
          tone={feedback.kind === "err" ? "likely" : "clear"}
          onDismiss={() => setFeedback(null)}
        >
          {feedback.msg}
        </NoticeBanner>
      )}

      {reportsQ.isLoading ? (
        <DataStateBox
          state="loading"
          title="Memuat daftar laporan..."
          message="Mengambil riwayat paket laporan yang pernah dibuat."
        />
      ) : reports.length === 0 ? (
        <DataStateBox
          state="empty"
          title="Belum ada paket laporan"
          message="Konfirmasi temuan terlebih dahulu di Antrean tinjauan, lalu tekan Buat draft laporan."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Reports List */}
          <aside className="xl:col-span-4 xl:sticky xl:top-[72px] surface-panel overflow-hidden">
            <div className="px-3.5 py-2.5 border-b border-line bg-panel-subtle flex items-center justify-between text-[11.5px] font-mono text-ink-3">
              <span>{reports.length} BERKAS</span>
              <span>STATUS</span>
            </div>
            <ul className="divide-y divide-line max-h-[calc(100dvh-210px)] overflow-y-auto">
              {reports.map((r) => {
                const active = r.id === selectedId;
                return (
                  <li key={r.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(r.id);
                        setSearchParams({ selected: String(r.id) });
                        setFeedback(null);
                      }}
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
                        <span className="font-mono text-xs font-semibold text-brand">
                          {r.report_no}
                        </span>
                        <StatusDot
                          tone={reportStatusTone(r.status)}
                          label={reportStatusLabel(r.status)}
                        />
                      </div>
                      <p className="text-[13px] font-medium text-ink mt-1 line-clamp-1">
                        {r.title}
                      </p>
                      <p className="font-mono text-[11px] text-ink-3 mt-0.5">
                        {r.item_count} domain · {formatWib(r.created_at)}
                      </p>
                    </button>
                  </li>
                );
              })}
            </ul>
          </aside>

          {/* Right Dossier Editor & Archival Document Preview */}
          <div className="xl:col-span-8 space-y-5">
            {detailQ.data && (
              <>
                <section className="surface-panel p-5 space-y-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <p className="eyebrow">
                        {detailQ.data.report.report_no} · {detailQ.data.template.display_name}
                      </p>
                      <h2 className="text-lg font-semibold tracking-[-0.015em] text-ink">
                        {detailQ.data.report.title}
                      </h2>
                      <p className="text-xs text-ink-2">
                        Tujuan: {detailQ.data.template.destination}
                      </p>
                    </div>

                    {/* Connected Export Button Group */}
                    <div className="inline-flex rounded-[6px] border border-line-strong overflow-hidden divide-x divide-line-strong shrink-0">
                      {(
                        [
                          { fmt: "pdf", label: "PDF" },
                          { fmt: "claims", label: "claims.json" },
                          { fmt: "json", label: "WebSentinel JSON" },
                          { fmt: "csv", label: "CSV" },
                        ] as const
                      ).map(({ fmt, label }) => (
                        <a
                          key={fmt}
                          href={`/api/reports/${detailQ.data!.report.id}/export?format=${fmt}`}
                          className="inline-flex items-center gap-1.5 h-8 px-2.5 bg-panel text-xs font-medium text-ink hover:bg-panel-raised transition-colors font-mono"
                        >
                          <Download className="w-3 h-3 text-ink-3" />
                          <span>{label}</span>
                        </a>
                      ))}
                    </div>
                  </div>

                  <ReportStepper status={detailQ.data.report.status} />

                  {detailQ.data.report.channel === "csirt_notice" && (
                    <NoticeBanner tone="info">
                      <strong>Notifikasi Insiden CSIRT:</strong> Dokumen ini ditujukan bagi tim IT /
                      CSIRT pengelola domain untuk membersihkan subpath terinjeksi tanpa memblokir
                      root domain institusi.
                    </NoticeBanner>
                  )}

                  {detailQ.data.missing_required_fields.length > 0 && (
                    <NoticeBanner tone="suspected">
                      Field wajib kanal belum lengkap sebelum status siap kirim:{" "}
                      <strong>{detailQ.data.missing_required_fields.join(", ")}</strong>
                    </NoticeBanner>
                  )}

                  {/* Draft Editor */}
                  {canReview &&
                    (detailQ.data.report.status === "draft" ||
                      detailQ.data.report.status === "ready") && (
                      <div className="space-y-3.5 border-t border-line pt-4">
                        <p className="eyebrow">SUNTING DRAFT</p>
                        <div>
                          <Label htmlFor="rep-title">Judul laporan</Label>
                          <Input
                            id="rep-title"
                            value={editTitle}
                            onChange={(e) => setEditTitle(e.target.value)}
                          />
                        </div>
                        <div>
                          <Label htmlFor="rep-summary">Ringkasan bukti</Label>
                          <Textarea
                            id="rep-summary"
                            value={editSummary}
                            onChange={(e) => setEditSummary(e.target.value)}
                          />
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          {detailQ.data.template.fields.map((f) => (
                            <div key={f.key}>
                              <Label htmlFor={`field-${f.key}`}>
                                {f.label} {f.required ? "*" : "(opsional)"}
                              </Label>
                              <Input
                                id={`field-${f.key}`}
                                placeholder={f.placeholder}
                                value={editPayload[f.key] ?? ""}
                                onChange={(e) =>
                                  setEditPayload((prev) => ({
                                    ...prev,
                                    [f.key]: e.target.value,
                                  }))
                                }
                              />
                            </div>
                          ))}
                        </div>
                        <Button
                          variant="default"
                          disabled={saveDraftMutation.isPending}
                          onClick={() => saveDraftMutation.mutate()}
                        >
                          {saveDraftMutation.isPending ? "Menyimpan..." : "Simpan perubahan"}
                        </Button>
                      </div>
                    )}

                  {/* Lifecycle Transitions */}
                  {canReview && (NEXT_TRANSITIONS[detailQ.data.report.status]?.length ?? 0) > 0 && (
                    <div className="space-y-3 border-t border-line pt-4">
                      <p className="eyebrow">TRANSISI STATUS MANUAL</p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <Label htmlFor="rep-extref">Nomor tiket kanal resmi</Label>
                          <Input
                            id="rep-extref"
                            placeholder="mis. ADUAN-2026-88123"
                            value={externalRef}
                            onChange={(e) => setExternalRef(e.target.value)}
                          />
                        </div>
                        <div>
                          <Label htmlFor="rep-note">Catatan transisi</Label>
                          <Input
                            id="rep-note"
                            placeholder="Dikirim lewat aduankonten.id..."
                            value={transitionNote}
                            onChange={(e) => setTransitionNote(e.target.value)}
                          />
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {NEXT_TRANSITIONS[detailQ.data.report.status].map((t) => (
                          <Button
                            key={t.to}
                            variant={
                              t.to === "submitted" || t.to === "ready"
                                ? "secondary"
                                : t.to === "rejected"
                                  ? "danger"
                                  : "outline"
                            }
                            disabled={transitionMutation.isPending}
                            onClick={() => transitionMutation.mutate(t.to)}
                          >
                            {t.label}
                          </Button>
                        ))}
                      </div>
                    </div>
                  )}
                </section>

                {/* Archival Copy-Ready Document Preview */}
                <section className="surface-panel overflow-hidden">
                  <div className="px-4 py-3 border-b border-line flex items-center justify-between gap-2">
                    <span className="eyebrow">PRATINJAU TEKS SIAP SALIN</span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        navigator.clipboard.writeText(detailQ.data!.copy_block);
                        setCopied(true);
                        setTimeout(() => setCopied(false), 2000);
                      }}
                    >
                      {copied ? <Check className="w-3.5 h-3.5 text-v-clear" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copied ? "Tersalin" : "Salin teks"}</span>
                    </Button>
                  </div>
                  <div className="p-4 bg-panel-subtle">
                    <pre className="rounded-[6px] border border-line bg-[#FAF9F6] text-[#1C1E22] p-5 text-xs font-mono whitespace-pre-wrap break-words max-h-[340px] overflow-y-auto leading-relaxed">
                      {detailQ.data.copy_block}
                    </pre>
                  </div>
                </section>

                {/* Audit Event Timeline */}
                <section className="surface-panel overflow-hidden">
                  <div className="px-4 py-3 border-b border-line">
                    <span className="eyebrow">
                      RIWAYAT STATUS &amp; TIKET ({detailQ.data.events.length})
                    </span>
                  </div>
                  <ul className="divide-y divide-line text-xs">
                    {detailQ.data.events.map((ev) => (
                      <li
                        key={ev.id}
                        className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2"
                      >
                        <div>
                          <span className="font-mono font-medium text-ink">
                            {ev.from_status
                              ? `${reportStatusLabel(ev.from_status)} → ${reportStatusLabel(ev.to_status)}`
                              : reportStatusLabel(ev.to_status)}
                          </span>{" "}
                          <span className="text-ink-2">oleh {ev.actor_name}</span>
                          {ev.note && <span className="text-ink-3"> · {ev.note}</span>}
                        </div>
                        <span className="font-mono text-ink-3">{formatWib(ev.created_at)}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              </>
            )}
          </div>
        </div>
      )}

      {/* Create Report Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent
          title="Buat draft laporan baru"
          description="Pilih satu atau lebih domain berstatus terkonfirmasi dan kanal pelaporan tujuan."
        >
          <div className="space-y-4">
            <div>
              <Label htmlFor="new-rep-channel">Kanal pelaporan resmi</Label>
              <Select
                id="new-rep-channel"
                value={newChannel}
                onValueChange={setNewChannel}
                options={(channelsQ.data ?? []).map((ch) => ({
                  value: ch.channel,
                  label: ch.display_name,
                }))}
                ariaLabel="Pilih kanal pelaporan"
              />
            </div>
            <div>
              <Label htmlFor="new-rep-title">Judul laporan (opsional)</Label>
              <Input
                id="new-rep-title"
                placeholder="Biarkan kosong untuk judul otomatis"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
              />
            </div>
            <div>
              <p className="text-xs font-medium text-ink-2 mb-2">
                Pilih domain terkonfirmasi ({pickedDomainIds.length} dipilih)
              </p>
              {confirmedDomainsQ.isLoading ? (
                <p className="text-xs text-ink-3">Memuat domain terkonfirmasi...</p>
              ) : (confirmedDomainsQ.data?.items ?? []).length === 0 ? (
                <p className="text-xs text-ink-2">
                  Belum ada domain berstatus terkonfirmasi. Konfirmasi temuan di Antrean tinjauan
                  terlebih dahulu.
                </p>
              ) : (
                <div className="max-h-48 overflow-y-auto rounded-[6px] border border-line bg-canvas divide-y divide-line">
                  {(confirmedDomainsQ.data?.items ?? []).map((d) => {
                    const checked = pickedDomainIds.includes(d.id);
                    return (
                      <label
                        key={d.id}
                        className="flex items-center justify-between gap-2 px-3 py-2 text-xs hover:bg-panel-raised/60 cursor-pointer"
                      >
                        <span className="flex items-center gap-2 font-mono text-ink min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            className="h-3.5 w-3.5 accent-brand shrink-0"
                            onChange={(e) => {
                              if (e.target.checked) {
                                setPickedDomainIds((p) => [...p, d.id]);
                                if (d.is_institutional && pickedDomainIds.length === 0) {
                                  setNewChannel("csirt_notice");
                                }
                              } else {
                                setPickedDomainIds((p) => p.filter((x) => x !== d.id));
                              }
                            }}
                          />
                          <span className="truncate">{d.host_display}</span>
                          {d.is_institutional && (
                            <span className="shrink-0 font-mono text-[10px] font-semibold text-v-info bg-v-info-bg border border-v-info-border rounded-[3px] px-1">
                              CSIRT
                            </span>
                          )}
                          {d.is_cloaked && (
                            <span className="shrink-0 font-mono text-[10px] font-semibold text-v-suspected bg-v-suspected-bg border border-v-suspected-border rounded-[3px] px-1">
                              CLOAK
                            </span>
                          )}
                        </span>
                        <span className="font-mono text-ink-3">skor {d.risk_score ?? 0}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <Button variant="outline" onClick={() => setCreateOpen(false)}>
                Batal
              </Button>
              <Button
                variant="default"
                disabled={pickedDomainIds.length === 0 || createMutation.isPending}
                onClick={() => createMutation.mutate()}
              >
                {createMutation.isPending ? "Menyusun..." : "Buat draft"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
