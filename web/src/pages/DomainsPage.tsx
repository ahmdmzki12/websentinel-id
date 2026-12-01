import React, { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, EyeOff, Landmark, RotateCcw, Search } from "lucide-react";
import { apiFetch } from "@/api/client";
import type { DomainRow } from "@/api/types";
import { Button } from "@/components/ui/button";
import { DataStateBox } from "@/components/ui/dialog";
import {
  Input,
  PageHeader,
  ScoreMeter,
  SegmentedControl,
  StatusDot,
  VerdictTag,
} from "@/components/ui/primitives";
import { Select } from "@/components/ui/select";
import {
  categoryLabel,
  formatNumberId,
  formatRelativeId,
  formatWib,
  livenessLabel,
  livenessTone,
  statusLabel,
  statusTone,
  verdictBadgeVariant,
  verdictLabel,
} from "@/lib/utils";

const QUICK_STATUS_TABS = [
  { value: "", label: "Semua" },
  { value: "pending_review", label: "Menunggu" },
  { value: "confirmed", label: "Terkonfirmasi" },
  { value: "reported", label: "Dilaporkan" },
  { value: "rejected", label: "Ditolak" },
];

const STATUS_OPTIONS = [
  { value: "", label: "Semua status" },
  { value: "pending_review", label: "Menunggu tinjauan" },
  { value: "confirmed", label: "Terkonfirmasi" },
  { value: "reported", label: "Dilaporkan" },
  { value: "resolved", label: "Tindak lanjut selesai" },
  { value: "rejected", label: "Ditolak" },
  { value: "low_risk", label: "Indikasi rendah" },
  { value: "dismissed", label: "Diabaikan" },
  { value: "queued", label: "Dalam antrean" },
  { value: "fetching", label: "Mengambil bukti" },
  { value: "analyzing", label: "Menganalisis" },
  { value: "fetch_failed", label: "Gagal ambil" },
];

const CATEGORY_OPTIONS = [
  { value: "", label: "Semua kategori" },
  { value: "online_gambling", label: "Diduga judi daring" },
  { value: "phishing", label: "Diduga phishing" },
  { value: "online_scam", label: "Diduga penipuan daring" },
  { value: "illegal_lending", label: "Diduga pinjol ilegal" },
  { value: "illegal_investment", label: "Diduga investasi ilegal" },
  { value: "benign", label: "Jinak" },
];

type SortKey = "score" | "last_seen" | "host";

export function DomainsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get("q") ?? "");
  const [status, setStatus] = useState(searchParams.get("status") ?? "");
  const [category, setCategory] = useState(searchParams.get("category") ?? "");
  const [cloakedOnly, setCloakedOnly] = useState(searchParams.get("cloaked") === "true");
  const [institutionalOnly, setInstitutionalOnly] = useState(
    searchParams.get("institutional") === "true",
  );
  const [sortBy, setSortBy] = useState<SortKey>("last_seen");
  const [sortAsc, setSortAsc] = useState(false);

  useEffect(() => {
    setQ(searchParams.get("q") ?? "");
    setStatus(searchParams.get("status") ?? "");
    setCategory(searchParams.get("category") ?? "");
    setCloakedOnly(searchParams.get("cloaked") === "true");
    setInstitutionalOnly(searchParams.get("institutional") === "true");
  }, [searchParams]);

  const domainsQ = useQuery({
    queryKey: ["domains", q, status, category, cloakedOnly, institutionalOnly],
    queryFn: () => {
      const p = new URLSearchParams();
      if (q.trim()) p.set("q", q.trim());
      if (status) p.set("status", status);
      if (category) p.set("category", category);
      if (cloakedOnly) p.set("cloaked", "true");
      if (institutionalOnly) p.set("institutional", "true");
      p.set("limit", "100");
      return apiFetch<{ items: DomainRow[]; next_cursor: string | null }>(
        `/api/domains?${p.toString()}`,
      );
    },
  });

  const updateParams = (
    nextQ: string,
    nextStatus: string,
    nextCat: string,
    nextCloaked = cloakedOnly,
    nextInst = institutionalOnly,
  ) => {
    const p: Record<string, string> = {};
    if (nextQ.trim()) p.q = nextQ.trim();
    if (nextStatus) p.status = nextStatus;
    if (nextCat) p.category = nextCat;
    if (nextCloaked) p.cloaked = "true";
    if (nextInst) p.institutional = "true";
    setSearchParams(p, { replace: true });
  };

  const toggleSort = (key: SortKey) => {
    if (sortBy === key) {
      setSortAsc((a) => !a);
    } else {
      setSortBy(key);
      setSortAsc(key === "host");
    }
  };

  const rawItems = domainsQ.data?.items ?? [];
  const items = useMemo(() => {
    const copy = [...rawItems];
    copy.sort((a, b) => {
      let cmp = 0;
      if (sortBy === "score") {
        cmp = (a.risk_score ?? -1) - (b.risk_score ?? -1);
      } else if (sortBy === "host") {
        cmp = a.host_display.localeCompare(b.host_display);
      } else {
        cmp = new Date(a.last_seen_at).getTime() - new Date(b.last_seen_at).getTime();
      }
      return sortAsc ? cmp : -cmp;
    });
    return copy;
  }, [rawItems, sortBy, sortAsc]);

  const hasFilter = Boolean(q.trim() || status || category || cloakedOnly || institutionalOnly);
  const quickTabVal = QUICK_STATUS_TABS.some((t) => t.value === status) ? status : "";

  const SortIcon = ({ col }: { col: SortKey }) =>
    sortBy === col ? (
      sortAsc ? (
        <ArrowUp className="w-3 h-3 text-ink" />
      ) : (
        <ArrowDown className="w-3 h-3 text-ink" />
      )
    ) : null;

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={`DIREKTORI DOMAIN · ${formatNumberId(items.length)} TAMPIL`}
        title="Direktori domain"
        description="Daftar kandidat yang ditemukan dari seluruh sumber discovery beserta skor risiko, status verifikasi, dan klaster jejaring."
        actions={
          hasFilter ? (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setQ("");
                setStatus("");
                setCategory("");
                setCloakedOnly(false);
                setInstitutionalOnly(false);
                setSearchParams({});
              }}
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset filter</span>
            </Button>
          ) : undefined
        }
      />

      {/* Compact Toolbar — Quick Status Tabs + Non-overlapping Filters */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              value={quickTabVal}
              onChange={(val) => {
                setStatus(val);
                updateParams(q, val, category);
              }}
              ariaLabel="Filter cepat status domain"
              options={QUICK_STATUS_TABS}
              className="shrink-0"
            />
            <Button
              type="button"
              variant={cloakedOnly ? "secondary" : "outline"}
              size="sm"
              aria-pressed={cloakedOnly}
              onClick={() => {
                const next = !cloakedOnly;
                setCloakedOnly(next);
                updateParams(q, status, category, next, institutionalOnly);
              }}
              className={
                cloakedOnly
                  ? "border-v-suspected-border bg-v-suspected-bg text-v-suspected"
                  : undefined
              }
            >
              <EyeOff className="w-3.5 h-3.5" />
              <span>Cloaking</span>
            </Button>
            <Button
              type="button"
              variant={institutionalOnly ? "secondary" : "outline"}
              size="sm"
              aria-pressed={institutionalOnly}
              onClick={() => {
                const next = !institutionalOnly;
                setInstitutionalOnly(next);
                updateParams(q, status, category, cloakedOnly, next);
              }}
              className={
                institutionalOnly
                  ? "border-v-info-border bg-v-info-bg text-v-info"
                  : undefined
              }
            >
              <Landmark className="w-3.5 h-3.5" />
              <span>Institusi teretas</span>
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
            <div className="relative flex-1 min-w-[180px] sm:flex-none sm:w-52">
              <Search className="w-3.5 h-3.5 text-ink-3 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                id="dom-search"
                placeholder="Cari domain..."
                aria-label="Cari domain"
                value={q}
                onChange={(e) => {
                  const val = e.target.value;
                  setQ(val);
                  updateParams(val, status, category);
                }}
                className="pl-8"
              />
            </div>
            <div className="w-[calc(50%-4px)] sm:w-40 shrink-0">
              <Select
                id="dom-status"
                value={status}
                onValueChange={(val) => {
                  setStatus(val);
                  updateParams(q, val, category);
                }}
                options={STATUS_OPTIONS}
                ariaLabel="Filter status pipeline"
              />
            </div>
            <div className="w-[calc(50%-4px)] sm:w-44 shrink-0">
              <Select
                id="dom-cat"
                value={category}
                onValueChange={(val) => {
                  setCategory(val);
                  updateParams(q, status, val);
                }}
                options={CATEGORY_OPTIONS}
                ariaLabel="Filter kategori"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Data Table */}
      {domainsQ.isLoading ? (
        <div className="surface-panel overflow-hidden">
          <div className="h-9 border-b border-line bg-panel-subtle" />
          <div className="divide-y divide-line">
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <div key={i} className="h-10 px-4 flex items-center gap-4">
                <div className="h-3 w-48 rounded skeleton-bar" />
                <div className="h-3 w-20 rounded skeleton-bar" />
                <div className="h-3 w-24 rounded skeleton-bar" />
                <div className="h-3 w-24 rounded skeleton-bar ml-auto" />
              </div>
            ))}
          </div>
        </div>
      ) : domainsQ.isError ? (
        <DataStateBox
          state="error"
          title="Gagal memuat direktori domain"
          message={domainsQ.error instanceof Error ? domainsQ.error.message : "Terjadi kesalahan."}
          action={
            <Button variant="outline" onClick={() => domainsQ.refetch()}>
              Coba lagi
            </Button>
          }
        />
      ) : items.length === 0 ? (
        <DataStateBox
          state="empty"
          title="Belum ada domain yang cocok"
          message="Ubah filter pencarian atau ajukan URL baru melalui tombol Ajukan URL di bilah navigasi."
        />
      ) : (
        <div className="surface-panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px] border-collapse">
              <thead>
                <tr className="border-b border-line bg-panel-subtle text-[11.5px] text-ink-3">
                  <th className="py-2.5 pl-4 pr-2.5 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("host")}
                      className="inline-flex items-center gap-1 hover:text-ink cursor-pointer"
                    >
                      <span>Domain / site key</span>
                      <SortIcon col="host" />
                    </button>
                  </th>
                  <th className="py-2.5 px-2.5 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("score")}
                      className="inline-flex items-center gap-1 hover:text-ink cursor-pointer"
                    >
                      <span>Skor</span>
                      <SortIcon col="score" />
                    </button>
                  </th>
                  <th className="py-2.5 px-2.5 font-medium">Verdict</th>
                  <th className="py-2.5 px-2.5 font-medium">Kategori</th>
                  <th className="py-2.5 px-2.5 font-medium">Status</th>
                  <th className="py-2.5 px-2.5 font-medium hidden 2xl:table-cell">Liveness</th>
                  <th className="py-2.5 px-2.5 font-medium">Klaster</th>
                  <th className="py-2.5 pl-2.5 pr-4 font-medium text-right">
                    <button
                      type="button"
                      onClick={() => toggleSort("last_seen")}
                      className="inline-flex items-center gap-1 hover:text-ink cursor-pointer ml-auto"
                    >
                      <span>Terdeteksi</span>
                      <SortIcon col="last_seen" />
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {items.map((d) => (
                  <tr
                    key={d.id}
                    className="h-10 hover:bg-panel-raised/60 transition-colors"
                  >
                    <td className="py-2 pl-4 pr-2.5 max-w-[200px]">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <Link
                          to={`/domains/${d.id}`}
                          title={d.host_display}
                          className="truncate font-mono text-xs font-medium text-ink hover:text-brand transition-colors"
                        >
                          {d.host_display}
                        </Link>
                        {d.is_cloaked && (
                          <span
                            title="Terdeteksi cloaking (Desktop vs Mobile + Google Referer)"
                            className="shrink-0 font-mono text-[10px] font-semibold text-v-suspected bg-v-suspected-bg border border-v-suspected-border rounded-[3px] px-1"
                          >
                            CLOAK
                          </span>
                        )}
                        {d.is_institutional && (
                          <span
                            title="Domain institusi resmi terindikasi injeksi subpath — gunakan Notifikasi CSIRT"
                            className="shrink-0 font-mono text-[10px] font-semibold text-v-info bg-v-info-bg border border-v-info-border rounded-[3px] px-1"
                          >
                            {d.institution_kind ? `.${d.institution_kind}` : "CSIRT"}
                          </span>
                        )}
                        {d.is_shared_host && (
                          <span className="shrink-0 font-mono text-[10px] text-ink-3 border border-line rounded-[3px] px-1">
                            shared
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2 px-2.5 whitespace-nowrap">
                      <ScoreMeter score={d.risk_score} />
                    </td>
                    <td className="py-2 px-2.5 whitespace-nowrap">
                      <VerdictTag variant={verdictBadgeVariant(d.verdict)}>
                        {verdictLabel(d.verdict)}
                      </VerdictTag>
                    </td>
                    <td
                      className="py-2 px-2.5 text-xs text-ink-2 max-w-[140px] truncate"
                      title={categoryLabel(d.category)}
                    >
                      {categoryLabel(d.category)}
                    </td>
                    <td className="py-2 px-2.5 whitespace-nowrap">
                      <StatusDot tone={statusTone(d.status)} label={statusLabel(d.status)} />
                    </td>
                    <td className="py-2 px-2.5 whitespace-nowrap hidden 2xl:table-cell">
                      <StatusDot tone={livenessTone(d.liveness)} label={livenessLabel(d.liveness)} />
                    </td>
                    <td className="py-2 px-2.5 font-mono text-xs whitespace-nowrap">
                      {d.cluster_id ? (
                        <Link
                          to={`/clusters?selected=${d.cluster_id}`}
                          className="text-brand hover:underline"
                        >
                          #{d.cluster_id}
                        </Link>
                      ) : (
                        <span className="text-ink-3">-</span>
                      )}
                    </td>
                    <td
                      className="py-2 pl-2.5 pr-4 font-mono text-[11.5px] text-ink-3 whitespace-nowrap text-right"
                      title={formatWib(d.last_seen_at)}
                    >
                      {formatRelativeId(d.last_seen_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
