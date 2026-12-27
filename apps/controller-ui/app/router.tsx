import {
  createBrowserRouter,
  Navigate,
  Outlet,
  useParams,
  useSearchParams,
} from "react-router";
import { useTranslations } from "use-intl";
import { GatewayStatusProvider } from "@/components/app-shell/gateway-status-provider";
import { AppLayout } from "@/components/app-shell/app-layout";
import { AuthForm } from "@/components/auth-form";
import { AuthGuard, useAuthUser } from "@/components/auth-guard";
import { ApplicationDetailDashboard } from "@/components/dashboard/application-detail-dashboard";
import { ApplicationsDashboard } from "@/components/dashboard/applications-dashboard";
import { ClientDetailDashboard } from "@/components/dashboard/client-detail-dashboard";
import { ClientsDashboard } from "@/components/dashboard/clients-dashboard";
import { DestinationsDashboard } from "@/components/dashboard/destinations-dashboard";
import { FlowsDashboard } from "@/components/dashboard/flows-dashboard";
import { InsightsDashboard } from "@/components/dashboard/insights-dashboard";
import { OverviewDashboard } from "@/components/dashboard/overview-dashboard";
import { PoliciesDashboard } from "@/components/dashboard/policies-dashboard";
import { SettingsDashboard } from "@/components/dashboard/settings-dashboard";
import { TrafficDashboard } from "@/components/dashboard/traffic-dashboard";
import type { PolicyActionKind } from "@/lib/network-types";
import type { TimeRangeValue } from "@/components/data/time-range-picker";
import { ErrorState } from "@/components/states/error-state";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/lib/navigation";

const STANDARD_RANGES = new Set(["1h", "24h", "7d", "30d", "custom"]);
const DESTINATION_RANGES = new Set(["15m", "1h", "24h", "7d", "30d", "custom"]);
const TRAFFIC_DIRECTIONS = new Set(["both", "download", "upload"]);
const TRAFFIC_SCOPES = new Set(["internet", "internal", "tunnel", "all"]);
const TRAFFIC_GROUPS = new Set([
  "none",
  "client",
  "application",
  "category",
  "protocol_l7",
  "protocol_l4",
  "protocol",
]);
const CLIENT_DETAIL_TABS = new Set([
  "overview",
  "applications",
  "domains",
  "destinations",
  "ports",
  "flows",
  "behaviors",
  "quality",
]);
const APPLICATION_DETAIL_TABS = new Set([
  "quality",
  "overview",
  "clients",
  "domains",
  "destinations",
  "flows",
]);
const FLOW_SORTS = new Set([
  "last_seen",
  "started",
  "download",
  "upload",
  "duration",
]);
const FLOW_ORDERS = new Set(["asc", "desc"]);

function queryValue(
  searchParams: URLSearchParams,
  key: string,
): string | undefined {
  return searchParams.get(key) ?? undefined;
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function parseValidatedCustomRange(searchParams: URLSearchParams) {
  const rangeParam = queryValue(searchParams, "range");
  const from = queryValue(searchParams, "from");
  const to = queryValue(searchParams, "to");
  const customFrom = from ? Date.parse(from) : Number.NaN;
  const customTo = to ? Date.parse(to) : Number.NaN;
  const validCustomRange =
    rangeParam === "custom" &&
    Number.isFinite(customFrom) &&
    Number.isFinite(customTo) &&
    customFrom < customTo;

  const initialRange = (
    validCustomRange
      ? "custom"
      : rangeParam && STANDARD_RANGES.has(rangeParam) && rangeParam !== "custom"
        ? rangeParam
        : "24h"
  ) as TimeRangeValue;

  return {
    initialRange,
    initialFrom: validCustomRange ? from : undefined,
    initialTo: validCustomRange ? to : undefined,
  };
}

function AuthenticatedLayout() {
  return (
    <GatewayStatusProvider>
      <Outlet />
    </GatewayStatusProvider>
  );
}

function OverviewRoute() {
  const username = useAuthUser();
  return <OverviewDashboard username={username} />;
}

function TrafficRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const range = queryValue(searchParams, "range");
  const direction = queryValue(searchParams, "direction");
  const group = queryValue(searchParams, "group");
  const scope = queryValue(searchParams, "scope");
  const normalizedGroup =
    group === "protocol"
      ? "protocol_l7"
      : group && TRAFFIC_GROUPS.has(group)
        ? group
        : "none";

  return (
    <TrafficDashboard
      username={username}
      initialRange={
        (range && STANDARD_RANGES.has(range) ? range : "24h") as TimeRangeValue
      }
      initialDirection={
        (direction && TRAFFIC_DIRECTIONS.has(direction)
          ? direction
          : "both") as "both" | "download" | "upload"
      }
      initialScope={
        (scope && TRAFFIC_SCOPES.has(scope) ? scope : "internet") as
          "internet" | "internal" | "tunnel" | "all"
      }
      initialGroupBy={
        normalizedGroup as
          | "none"
          | "client"
          | "application"
          | "category"
          | "protocol_l7"
          | "protocol_l4"
      }
      initialFrom={queryValue(searchParams, "from")}
      initialTo={queryValue(searchParams, "to")}
    />
  );
}

function ClientsRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const rawId = queryValue(searchParams, "id");
  const id = rawId ? Number(rawId) : Number.NaN;

  return (
    <ClientsDashboard
      username={username}
      initialSearch={queryValue(searchParams, "search") ?? ""}
      initialSelectedId={Number.isInteger(id) && id > 0 ? id : undefined}
    />
  );
}

function ClientDetailRoute() {
  const username = useAuthUser();
  const { id: rawId } = useParams();
  const [searchParams] = useSearchParams();
  const tClients = useTranslations("clients");
  const id = rawId ? Number(rawId) : Number.NaN;

  if (!Number.isInteger(id) || id <= 0) {
    return (
      <AppLayout title={tClients("detail.title")} username={username}>
        <ErrorState
          title="404"
          message={tClients("notFound")}
          action={
            <Link
              href="/clients"
              className={buttonVariants({ variant: "outline", size: "sm" })}
            >
              {tClients("detail.back")}
            </Link>
          }
        />
      </AppLayout>
    );
  }

  const rawTab = queryValue(searchParams, "tab");
  const tab = rawTab && CLIENT_DETAIL_TABS.has(rawTab) ? rawTab : "overview";

  return (
    <ClientDetailDashboard
      username={username}
      clientId={id}
      initialTab={
        tab as
          | "overview"
          | "applications"
          | "domains"
          | "destinations"
          | "ports"
          | "flows"
          | "behaviors"
          | "quality"
      }
    />
  );
}

function ApplicationsRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const { initialRange, initialFrom, initialTo } =
    parseValidatedCustomRange(searchParams);

  return (
    <ApplicationsDashboard
      username={username}
      initialSearch={queryValue(searchParams, "search") ?? ""}
      initialSelectedId={queryValue(searchParams, "id")}
      initialSelectedCategory={queryValue(searchParams, "category")}
      initialRange={initialRange}
      initialFrom={initialFrom}
      initialTo={initialTo}
    />
  );
}

function ApplicationDetailRoute() {
  const username = useAuthUser();
  const { id = "" } = useParams();
  const [searchParams] = useSearchParams();
  const applicationId = safeDecodeURIComponent(id);
  const rawTab = queryValue(searchParams, "tab");
  const rawCategory = queryValue(searchParams, "category");
  const { initialRange, initialFrom, initialTo } =
    parseValidatedCustomRange(searchParams);
  const tab =
    rawTab && APPLICATION_DETAIL_TABS.has(rawTab) ? rawTab : "overview";

  return (
    <ApplicationDetailDashboard
      username={username}
      applicationId={applicationId}
      categoryId={rawCategory}
      initialRange={initialRange}
      initialFrom={initialFrom}
      initialTo={initialTo}
      initialTab={
        tab as
          | "quality"
          | "overview"
          | "clients"
          | "domains"
          | "destinations"
          | "flows"
      }
    />
  );
}

function DestinationsRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const rawPage = queryValue(searchParams, "page");
  const page = rawPage ? Number(rawPage) : Number.NaN;
  const rangeParam = queryValue(searchParams, "range");
  const range = (
    rangeParam && DESTINATION_RANGES.has(rangeParam) ? rangeParam : "24h"
  ) as TimeRangeValue;
  const viewParam = queryValue(searchParams, "view");
  const view = viewParam === "table" ? "table" : "map";

  return (
    <DestinationsDashboard
      username={username}
      initialPage={Number.isInteger(page) && page > 0 ? page : 1}
      initialSelectedIp={queryValue(searchParams, "ip")}
      initialRange={range}
      initialFrom={queryValue(searchParams, "from")}
      initialTo={queryValue(searchParams, "to")}
      initialView={view}
    />
  );
}

function FlowsRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const range = queryValue(searchParams, "range");
  const sort = queryValue(searchParams, "sort");
  const order = queryValue(searchParams, "order");

  const dataQuery: Record<string, string> = {};
  for (const [key, value] of searchParams.entries()) {
    if (key !== "flow" && !(key in dataQuery)) {
      dataQuery[key] = value;
    }
  }

  return (
    <FlowsDashboard
      key={JSON.stringify(dataQuery)}
      username={username}
      initialRange={
        (range && STANDARD_RANGES.has(range) ? range : "24h") as TimeRangeValue
      }
      initialFrom={queryValue(searchParams, "from")}
      initialTo={queryValue(searchParams, "to")}
      initialSearch={queryValue(searchParams, "search") ?? ""}
      initialClient={queryValue(searchParams, "client") ?? ""}
      initialApplication={queryValue(searchParams, "application") ?? ""}
      initialDomain={queryValue(searchParams, "domain") ?? ""}
      initialIp={queryValue(searchParams, "ip") ?? ""}
      initialProtocol={queryValue(searchParams, "protocol") ?? ""}
      initialPort={queryValue(searchParams, "port") ?? ""}
      initialDirection={queryValue(searchParams, "direction") ?? ""}
      initialScope={queryValue(searchParams, "scope") ?? ""}
      initialPathType={queryValue(searchParams, "path_type") ?? ""}
      initialNat={queryValue(searchParams, "nat") ?? ""}
      initialSort={sort && FLOW_SORTS.has(sort) ? sort : "last_seen"}
      initialOrder={
        (order && FLOW_ORDERS.has(order) ? order : "desc") as "asc" | "desc"
      }
      initialCursor={queryValue(searchParams, "cursor")}
      initialHistory={queryValue(searchParams, "history")}
      initialSelectedFlow={queryValue(searchParams, "flow")}
    />
  );
}

function InsightsRoute() {
  const username = useAuthUser();
  return <InsightsDashboard username={username} />;
}

function PoliciesRoute() {
  const username = useAuthUser();
  const [searchParams] = useSearchParams();
  const wantsCreate = searchParams.get("create") === "1";
  const rawAction = queryValue(searchParams, "action");
  const action: PolicyActionKind | undefined =
    rawAction === "block" || rawAction === "allow" || rawAction === "limit"
      ? rawAction
      : undefined;
  const initialCreate = wantsCreate
    ? {
        client: queryValue(searchParams, "client"),
        application: queryValue(searchParams, "application"),
        category: queryValue(searchParams, "category"),
        action,
        name: queryValue(searchParams, "name"),
      }
    : undefined;
  return (
    <PoliciesDashboard username={username} initialCreate={initialCreate} />
  );
}

function SettingsRoute() {
  const username = useAuthUser();
  return <SettingsDashboard username={username} />;
}

function NotFoundRoute() {
  const username = useAuthUser();
  const tError = useTranslations("states.error");
  const tNav = useTranslations("navigation");

  return (
    <AppLayout title="404" username={username}>
      <ErrorState
        title="404"
        message={tError("defaultMessage")}
        action={
          <Link
            href="/netqmon"
            className={buttonVariants({ variant: "outline", size: "sm" })}
          >
            {tNav("overview")}
          </Link>
        }
      />
    </AppLayout>
  );
}

export const router = createBrowserRouter([
  {
    path: "/",
    element: <Navigate to="/netqmon" replace />,
  },
  {
    path: "/setup",
    element: <AuthForm mode="setup" />,
  },
  {
    path: "/login",
    element: <AuthForm mode="login" />,
  },
  {
    element: <AuthGuard />,
    children: [
      {
        element: <AuthenticatedLayout />,
        children: [
          {
            path: "/netqmon",
            element: <OverviewRoute />,
          },
          {
            path: "/traffic",
            element: <TrafficRoute />,
          },
          {
            path: "/clients",
            element: <ClientsRoute />,
          },
          {
            path: "/clients/:id",
            element: <ClientDetailRoute />,
          },
          {
            path: "/applications",
            element: <ApplicationsRoute />,
          },
          {
            path: "/applications/:id",
            element: <ApplicationDetailRoute />,
          },
          {
            path: "/destinations",
            element: <DestinationsRoute />,
          },
          {
            path: "/flows",
            element: <FlowsRoute />,
          },
          {
            path: "/network-quality",
            lazy: async () => ({
              Component: (
                await import("@/components/dashboard/network-quality-dashboard")
              ).NetworkQualityDashboard,
            }),
          },
          {
            path: "/insights",
            element: <InsightsRoute />,
          },
          {
            path: "/policies",
            element: <PoliciesRoute />,
          },
          {
            path: "/settings",
            element: <SettingsRoute />,
          },
          {
            path: "*",
            element: <NotFoundRoute />,
          },
        ],
      },
    ],
  },
]);
