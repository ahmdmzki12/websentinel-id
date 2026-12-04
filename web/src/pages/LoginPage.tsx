import React, { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { ArrowRight, Moon, Sun } from "lucide-react";
import { apiFetch } from "@/api/client";
import type { SessionUser } from "@/api/types";
import { BrandIcon } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Input, Label, NoticeBanner } from "@/components/ui/primitives";
import { useTheme } from "@/lib/theme";

const PIPELINE_STAGES = [
  {
    code: "01",
    title: "Discovery pasif multi-sumber",
    detail: "CT logs, threat feeds publik, search API, dan pelacakan tautan mirror.",
  },
  {
    code: "02",
    title: "Pengumpulan bukti immutable",
    detail: "Hanya HTTP GET halaman publik, hash SHA-256, dan screenshot tersimpan di R2.",
  },
  {
    code: "03",
    title: "Triase heuristik & LLM terikat bukti",
    detail: "Normalisasi anti-obfuscation dan kutipan terverifikasi nomor baris HTML.",
  },
  {
    code: "04",
    title: "Verifikasi manusia & paket laporan",
    detail: "Keputusan akhir oleh analis dengan ekspor PDF, JSON, dan CSV kanal resmi.",
  },
];

const LAST_LOGIN_EMAIL_KEY = "ws_last_login_email";

function readSavedEmail(): string {
  try {
    return window.localStorage.getItem(LAST_LOGIN_EMAIL_KEY) ?? "";
  } catch {
    return "";
  }
}

function saveLoginEmail(value: string) {
  try {
    if (value) {
      window.localStorage.setItem(LAST_LOGIN_EMAIL_KEY, value);
    } else {
      window.localStorage.removeItem(LAST_LOGIN_EMAIL_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export function LoginPage({ onSuccess }: { onSuccess: (user: SessionUser) => void }) {
  const [email, setEmail] = useState(readSavedEmail);
  const [password, setPassword] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const { theme, toggleTheme } = useTheme();

  const loginMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ user: SessionUser }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: email.trim(), password }),
      }),
    onSuccess: (res) => {
      setErrorMsg(null);
      onSuccess(res.user);
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
    },
  });

  return (
    <div className="min-h-dvh grid grid-cols-1 lg:grid-cols-12 bg-canvas text-ink">
      {/* Left Editorial Dossier Column */}
      <aside className="hidden lg:flex lg:col-span-6 xl:col-span-7 flex-col justify-between bg-panel border-r border-line p-8 xl:p-11">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <BrandIcon className="w-7 h-7" />
            <div className="flex items-baseline gap-1.5">
              <span className="text-[15px] font-semibold tracking-[-0.015em] text-ink">
                WebSentinel
              </span>
              <span className="font-mono text-[11px] text-ink-3">ID</span>
            </div>
          </div>
          <span className="eyebrow">DEFENSIVE OSINT WORKBENCH</span>
        </div>

        <div className="max-w-lg space-y-6 my-auto py-4">
          <div className="space-y-3">
            <p className="eyebrow">ARSIP &amp; TRIASE FORENSIK</p>
            <h1 className="text-[32px] xl:text-[36px] leading-[1.14] font-semibold tracking-[-0.025em] text-ink">
              Temukan, verifikasi bukti, dan susun laporan resmi secara terukur.
            </h1>
            <p className="text-[14.5px] leading-[1.6] text-ink-2">
              Ruang kerja analis untuk memeriksa indikasi situs ilegal secara pasif, menelusuri
              klaster rekening dan kontak publik, serta mengemas berkas aduan terstruktur.
            </p>
          </div>

          <ol className="divide-y divide-line border-y border-line">
            {PIPELINE_STAGES.map((stage) => (
              <li key={stage.code} className="py-3.5 flex items-start gap-4">
                <span className="font-mono text-xs font-medium text-brand pt-0.5 shrink-0">
                  {stage.code}
                </span>
                <div className="min-w-0">
                  <p className="text-[13.5px] font-medium text-ink">{stage.title}</p>
                  <p className="text-xs text-ink-2 mt-0.5 leading-relaxed">{stage.detail}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>

        <div className="flex items-center justify-between text-xs text-ink-3 border-t border-line pt-5">
          <span>Pengumpulan pasif (HTTP GET) · Keputusan akhir di tangan analis</span>
          <span className="font-mono">WIB (UTC+7)</span>
        </div>
      </aside>

      {/* Right Authentication Form Column (cardless, focused) */}
      <main className="lg:col-span-6 xl:col-span-5 flex flex-col justify-between p-6 sm:p-8">
        <div className="flex items-center justify-between">
          <div className="flex lg:hidden items-center gap-2.5">
            <BrandIcon className="w-6 h-6" />
            <span className="text-sm font-semibold tracking-[-0.015em]">WebSentinel ID</span>
          </div>
          <div className="hidden lg:block" />
          <Button
            variant="ghost"
            size="sm"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "Beralih ke tema terang" : "Beralih ke tema gelap"}
          >
            {theme === "dark" ? (
              <>
                <Sun className="w-3.5 h-3.5" />
                <span>Terang</span>
              </>
            ) : (
              <>
                <Moon className="w-3.5 h-3.5" />
                <span>Gelap</span>
              </>
            )}
          </Button>
        </div>

        <div className="w-full max-w-[360px] mx-auto my-auto py-6 space-y-6">
          <div className="space-y-1.5">
            <p className="eyebrow">AUTENTIKASI ANALIS</p>
            <h2 className="text-[22px] font-semibold tracking-[-0.02em] text-ink">
              Masuk ke meja investigasi
            </h2>
            <p className="text-[13px] text-ink-2 leading-relaxed">
              Gunakan kredensial operator terdaftar untuk mengakses antrean tinjauan dan berkas
              bukti.
            </p>
          </div>

          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              loginMutation.mutate();
            }}
          >
            <div>
              <Label htmlFor="login-email">Email operator</Label>
              <Input
                id="login-email"
                type="email"
                autoComplete="username"
                required
                placeholder="admin@websentinel.id"
                value={email}
                onChange={(e) => {
                  const next = e.target.value;
                  setEmail(next);
                  saveLoginEmail(next);
                }}
                className="h-10 sm:h-10"
              />
            </div>

            <div>
              <Label htmlFor="login-password">Kata sandi</Label>
              <Input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                placeholder="Masukkan kata sandi"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="h-10 sm:h-10"
              />
            </div>

            {errorMsg && <NoticeBanner tone="likely">{errorMsg}</NoticeBanner>}

            <Button
              type="submit"
              variant="default"
              size="lg"
              className="w-full"
              disabled={loginMutation.isPending}
            >
              <span>{loginMutation.isPending ? "Memverifikasi sesi..." : "Masuk"}</span>
              {!loginMutation.isPending && <ArrowRight className="w-4 h-4" strokeWidth={1.75} />}
            </Button>
          </form>
        </div>

        <footer className="text-[11.5px] text-ink-3 flex items-center justify-between border-t border-line pt-4 lg:border-t-0">
          <span className="lg:hidden">Pengumpulan pasif · Human-in-the-loop</span>
          <span className="hidden lg:inline">Sesi dilindungi cookie HttpOnly &amp; CSRF</span>
          <span className="font-mono">v0.1.0</span>
        </footer>
      </main>
    </div>
  );
}
