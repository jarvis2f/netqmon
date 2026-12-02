import React, { useMemo } from "react";
import {
  Link as RouterLink,
  useLocation,
  useNavigate,
  useSearchParams as useRouterSearchParams,
  type LinkProps as RouterLinkProps,
} from "react-router";

export interface LinkProps extends Omit<RouterLinkProps, "to" | "prefetch"> {
  href: string;
  prefetch?: boolean | RouterLinkProps["prefetch"];
  scroll?: boolean;
}

export function Link({
  href,
  prefetch: _prefetch,
  scroll: _scroll,
  ...props
}: LinkProps) {
  void _prefetch;
  void _scroll;
  return <RouterLink to={href} {...props} />;
}

export interface RouterNavigationOptions {
  scroll?: boolean;
}

export function useRouter() {
  const navigate = useNavigate();

  return useMemo(
    () => ({
      push(href: string, _options?: RouterNavigationOptions) {
        void _options;
        void navigate(href);
      },
      replace(href: string, _options?: RouterNavigationOptions) {
        void _options;
        void navigate(href, { replace: true });
      },
      back() {
        void navigate(-1);
      },
      refresh() {
        // SPA state updates via React context/effects rather than server re-render.
      },
    }),
    [navigate],
  );
}

export function usePathname(): string {
  return useLocation().pathname;
}

export function useSearchParams(): URLSearchParams {
  const [searchParams] = useRouterSearchParams();
  return searchParams;
}
