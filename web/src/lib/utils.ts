import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatNumberId(value: number): string {
  return new Intl.NumberFormat("id-ID").format(value);
}

export function formatPercentId(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined || Number.isNaN(ratio)) return "-";
  return new Intl.NumberFormat("id-ID", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(ratio * 100) + "%";
}

export function formatWib(iso?: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return (
    new Intl.DateTimeFormat("id-ID", {
      timeZone: "Asia/Jakarta",
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(d) + " WIB"
  );
}

export function formatRelativeId(iso?: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "-";
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return "Baru saja";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins} mnt lalu`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} jam lalu`;
  const days = Math.floor(hours / 24);
  return `${days} hari lalu`;
}

export function categoryLabel(cat?: string | null): string {
  switch (cat) {
    case "online_gambling":
      return "Diduga judi daring";
    case "phishing":
      return "Diduga phishing";
    case "online_scam":
      return "Diduga penipuan daring";
    case "illegal_lending":
      return "Diduga pinjol ilegal";
    case "illegal_investment":
      return "Diduga investasi ilegal";
    case "other_illegal":
      return "Diduga konten ilegal";
    case "benign":
      return "Jinak";
    default:
      return "Belum terklasifikasi";
  }
}

export function categoryBadgeVariant(
  cat?: string | null,
): "violet" | "cyan" | "suspected" | "info" | "verified" | "neutral" {
  switch (cat) {
    case "online_gambling":
      return "violet";
    case "phishing":
      return "cyan";
    case "online_scam":
      return "suspected";
    case "illegal_lending":
      return "info";
    case "illegal_investment":
      return "verified";
    default:
      return "neutral";
  }
}

export function verdictLabel(v?: string | null): string {
  switch (v) {
    case "likely":
      return "Terindikasi kuat";
    case "suspected":
      return "Diduga";
    case "low":
      return "Indikasi rendah";
    case "benign":
      return "Jinak";
    default:
      return "Menunggu";
  }
}

export function verdictBadgeVariant(
  v?: string | null,
): "likely" | "suspected" | "info" | "verified" | "neutral" {
  switch (v) {
    case "likely":
      return "likely";
    case "suspected":
      return "suspected";
    case "low":
      return "info";
    case "benign":
      return "verified";
    default:
      return "neutral";
  }
}

export function statusLabel(s?: string | null): string {
  switch (s) {
    case "discovered":
      return "Ditemukan";
    case "queued":
      return "Dalam antrean";
    case "fetching":
      return "Mengambil bukti";
    case "fetch_failed":
      return "Gagal ambil";
    case "analyzing":
      return "Menganalisis";
    case "dismissed":
      return "Diabaikan";
    case "low_risk":
      return "Indikasi rendah";
    case "pending_review":
      return "Menunggu tinjauan";
    case "confirmed":
      return "Terkonfirmasi";
    case "rejected":
      return "Ditolak";
    case "reported":
      return "Dilaporkan";
    case "resolved":
      return "Tindak lanjut selesai";
    default:
      return s ?? "-";
  }
}

export function livenessLabel(l?: string | null): string {
  switch (l) {
    case "up":
      return "Aktif";
    case "down":
      return "Tidak aktif";
    case "blocked_suspected":
      return "Diduga diblokir ISP";
    case "moved":
      return "Pindah domain";
    default:
      return "Belum diperiksa";
  }
}

export function statusTone(
  s?: string | null,
): "clear" | "likely" | "suspected" | "info" | "violet" | "neutral" {
  switch (s) {
    case "confirmed":
    case "resolved":
      return "clear";
    case "pending_review":
      return "likely";
    case "reported":
      return "info";
    case "fetching":
    case "analyzing":
    case "queued":
      return "violet";
    case "fetch_failed":
    case "rejected":
      return "suspected";
    default:
      return "neutral";
  }
}

export function livenessTone(
  l?: string | null,
): "clear" | "likely" | "suspected" | "info" | "neutral" {
  switch (l) {
    case "up":
      return "likely";
    case "down":
    case "blocked_suspected":
      return "clear";
    case "moved":
      return "suspected";
    default:
      return "neutral";
  }
}
