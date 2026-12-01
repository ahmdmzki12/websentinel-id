import React, { Suspense, lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "@/api/client";
import type { SessionUser } from "@/api/types";
import { AppShell } from "@/components/AppShell";
import { DataStateBox } from "@/components/ui/dialog";
import { ThemeProvider } from "@/lib/theme";
import { LoginPage } from "@/pages/LoginPage";

const DashboardPage = lazy(() =>
  import("@/pages/DashboardPage").then((m) => ({ default: m.DashboardPage })),
);
const ReviewQueuePage = lazy(() =>
  import("@/pages/ReviewQueuePage").then((m) => ({ default: m.ReviewQueuePage })),
);
const DomainsPage = lazy(() =>
  import("@/pages/DomainsPage").then((m) => ({ default: m.DomainsPage })),
);
const DomainDetailPage = lazy(() =>
  import("@/pages/DomainDetailPage").then((m) => ({ default: m.DomainDetailPage })),
);
const CrawlerLogsPage = lazy(() =>
  import("@/pages/CrawlerLogsPage").then((m) => ({ default: m.CrawlerLogsPage })),
);
const ClustersPage = lazy(() =>
  import("@/pages/ClustersPage").then((m) => ({ default: m.ClustersPage })),
);
const ReportsPage = lazy(() =>
  import("@/pages/ReportsPage").then((m) => ({ default: m.ReportsPage })),
);
const AdminPage = lazy(() =>
  import("@/pages/AdminPage").then((m) => ({ default: m.AdminPage })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10_000,
    },
  },
});

function RouteFallback() {
  return (
    <div className="py-6">
      <DataStateBox
        state="loading"
        title="Memuat tampilan..."
        message="Menyiapkan modul halaman investigasi."
      />
    </div>
  );
}

function AuthenticatedApp() {
  const qc = useQueryClient();

  const meQ = useQuery({
    queryKey: ["auth-me"],
    queryFn: () => apiFetch<SessionUser>("/api/auth/me"),
    retry: false,
  });

  const handleLogout = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    qc.setQueryData(["auth-me"], null);
    qc.clear();
  };

  if (meQ.isLoading) {
    return (
      <div className="min-h-dvh bg-canvas flex items-center justify-center p-6">
        <div className="max-w-sm w-full">
          <DataStateBox
            state="loading"
            title="Memeriksa sesi autentikasi..."
            message="Menghubungi WebSentinel ID API untuk memverifikasi sesi aktif."
          />
        </div>
      </div>
    );
  }

  const user = meQ.data ?? null;

  if (!user) {
    return (
      <Routes>
        <Route
          path="/login"
          element={<LoginPage onSuccess={(u) => qc.setQueryData(["auth-me"], u)} />}
        />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <AppShell user={user} onLogout={handleLogout}>
      <Suspense fallback={<RouteFallback />}>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/review-queue" element={<ReviewQueuePage userRole={user.role} />} />
          <Route path="/domains" element={<DomainsPage />} />
          <Route path="/domains/:id" element={<DomainDetailPage userRole={user.role} />} />
          <Route path="/crawler-logs" element={<CrawlerLogsPage userRole={user.role} />} />
          <Route path="/clusters" element={<ClustersPage userRole={user.role} />} />
          <Route path="/reports" element={<ReportsPage userRole={user.role} />} />
          <Route path="/admin" element={<AdminPage userRole={user.role} />} />
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </AppShell>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AuthenticatedApp />
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
