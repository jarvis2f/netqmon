import { createContext, useContext, useEffect, useState } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { useTranslations } from "use-intl";
import NavigationLoading from "@/components/app-shell/navigation-loading";
import { AppLayout } from "@/components/app-shell/app-layout";
import { DemoUpgradeModal } from "@/components/demo/demo-upgrade-modal";
import {
  type DemoComparisonSummary,
  type DemoEdition,
  RuntimeModeProvider,
  writeDemoEditionCookie,
} from "@/components/runtime-mode-provider";
import { ErrorState } from "@/components/states/error-state";

interface AuthContextValue {
  username: string;
}

const AuthContext = createContext<AuthContextValue | null>(null);

interface AuthMePayload {
  user?: { id?: string; username?: string } | null;
  demo_mode?: boolean;
  demo_edition?: DemoEdition;
  demo_comparison?: DemoComparisonSummary | null;
  data?: {
    user?: { id?: string; username?: string } | null;
    demo_mode?: boolean;
    demo_edition?: DemoEdition;
    demo_comparison?: DemoComparisonSummary | null;
  } | null;
}

type AuthState =
  | { status: "loading" }
  | {
      status: "authenticated";
      username: string;
      isDemo: boolean;
      demoEdition: DemoEdition;
      demoComparison: DemoComparisonSummary | null;
    }
  | { status: "unauthenticated" }
  | { status: "error"; message?: string };

export function useAuthUser(): string {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuthUser must be used within AuthGuard");
  }
  return ctx.username;
}

export function AuthGuard() {
  const location = useLocation();
  const tStatus = useTranslations("common.status");
  const tError = useTranslations("states.error");
  const [state, setState] = useState<AuthState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function verify() {
      setState({ status: "loading" });
      try {
        if (typeof window !== "undefined") {
          const urlEdition = new URLSearchParams(window.location.search)
            .get("edition")
            ?.trim()
            .toLowerCase();
          if (urlEdition === "community" || urlEdition === "pro") {
            writeDemoEditionCookie(urlEdition);
          }
        }
        const response = await fetch("/api/auth/me", {
          cache: "no-store",
          signal: controller.signal,
        });
        if (response.status === 401) {
          setState({ status: "unauthenticated" });
          return;
        }
        if (!response.ok) {
          throw new Error(`Session check failed (${response.status})`);
        }
        const payload = (await response.json()) as AuthMePayload;
        const username =
          payload?.user?.username ?? payload?.data?.user?.username;
        if (!username) {
          setState({ status: "unauthenticated" });
          return;
        }
        const isDemo = Boolean(
          payload?.demo_mode ?? payload?.data?.demo_mode ?? false,
        );
        const rawEdition =
          payload?.demo_edition ?? payload?.data?.demo_edition ?? "pro";
        const demoEdition: DemoEdition =
          rawEdition === "community" ? "community" : "pro";
        const demoComparison =
          payload?.demo_comparison ?? payload?.data?.demo_comparison ?? null;
        if (!controller.signal.aborted) {
          setState({
            status: "authenticated",
            username,
            isDemo,
            demoEdition,
            demoComparison,
          });
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        setState({
          status: "error",
          message: err instanceof Error ? err.message : undefined,
        });
      }
    }

    void verify();
    return () => controller.abort();
  }, [attempt]);

  if (state.status === "loading") {
    return <NavigationLoading />;
  }

  if (state.status === "unauthenticated") {
    const nextPath = `${location.pathname}${location.search}`;
    return (
      <Navigate to={`/login?next=${encodeURIComponent(nextPath)}`} replace />
    );
  }

  if (state.status === "error") {
    return (
      <AppLayout title={tStatus("loading")} username={null}>
        <ErrorState
          title={tError("defaultTitle")}
          message={state.message ?? tError("defaultMessage")}
          onRetry={() => setAttempt((count) => count + 1)}
        />
      </AppLayout>
    );
  }

  return (
    <RuntimeModeProvider
      isDemo={state.isDemo}
      demoEdition={state.demoEdition}
      demoComparison={state.demoComparison}
    >
      <AuthContext.Provider value={{ username: state.username }}>
        <Outlet />
        <DemoUpgradeModal />
      </AuthContext.Provider>
    </RuntimeModeProvider>
  );
}
