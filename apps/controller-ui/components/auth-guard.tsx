import { createContext, useContext, useEffect, useState } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { useTranslations } from "use-intl";
import NavigationLoading from "@/components/app-shell/navigation-loading";
import { AppLayout } from "@/components/app-shell/app-layout";
import { RuntimeModeProvider } from "@/components/runtime-mode-provider";
import { ErrorState } from "@/components/states/error-state";

interface AuthContextValue {
  username: string;
}

const AuthContext = createContext<AuthContextValue | null>(null);

interface AuthMePayload {
  user?: { id?: string; username?: string } | null;
  demo_mode?: boolean;
  data?: {
    user?: { id?: string; username?: string } | null;
    demo_mode?: boolean;
  } | null;
}

type AuthState =
  | { status: "loading" }
  | { status: "authenticated"; username: string; isDemo: boolean }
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
        if (!controller.signal.aborted) {
          setState({ status: "authenticated", username, isDemo });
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
    <RuntimeModeProvider isDemo={state.isDemo}>
      <AuthContext.Provider value={{ username: state.username }}>
        <Outlet />
      </AuthContext.Provider>
    </RuntimeModeProvider>
  );
}
