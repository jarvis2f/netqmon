"use client";

import { Popover } from "@base-ui/react/popover";
import { ExternalLink } from "lucide-react";
import { useTranslations } from "use-intl";
import {
  CopyValueButton,
  valueActionClass,
} from "@/components/ui/copy-value-button";
import {
  cloudflareAsnUrl,
  cloudflareDomainUrl,
  ipInfoUrl,
  isIpLiteral,
  isLocalIp,
} from "@/lib/formatters";
import { cn } from "@/lib/utils";

export function LookupValue({
  value,
  kind,
  className,
}: {
  value: string;
  kind: "domain" | "ip" | "asn";
  className?: string;
}) {
  const t = useTranslations("common.actions");
  let href: string | undefined;
  switch (kind) {
    case "domain":
      // An IP literal is not a domain; keep it copyable without a domain lookup.
      if (!isIpLiteral(value)) href = cloudflareDomainUrl(value);
      break;
    case "ip":
      if (!isLocalIp(value)) href = ipInfoUrl(value);
      break;
    case "asn":
      href = cloudflareAsnUrl(value);
      break;
  }
  const lookupLabel = t("lookUpValue", {
    value,
    service: kind === "ip" ? "IPinfo" : "Cloudflare Radar",
  });

  return (
    <span
      className={cn("inline-flex max-w-full min-w-0 align-middle", className)}
      onClick={(event) => event.stopPropagation()}
    >
      <Popover.Root>
        <Popover.Trigger
          render={<span />}
          nativeButton={false}
          openOnHover
          delay={150}
          closeDelay={150}
          className={cn(
            "min-w-0 cursor-text truncate rounded-sm select-text focus-visible:outline-2 focus-visible:outline-ring",
            kind === "ip" && "font-mono tabular-nums",
          )}
        >
          {value}
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Positioner side="right" sideOffset={6} className="z-[60]">
            <Popover.Popup
              aria-label={t("valueActions", { value })}
              className={cn(
                "flex items-center gap-0.5 rounded-md bg-popover p-0.5 text-popover-foreground shadow-sm ring-1 ring-border/70 outline-none",
                "motion-safe:data-open:transition-opacity motion-safe:duration-100 data-starting-style:opacity-0",
                "pointer-fine:[&>:is(button,a)]:size-6 pointer-coarse:gap-2",
              )}
            >
              <CopyValueButton value={value} />
              {href && (
                <>
                  <span
                    aria-hidden="true"
                    className="h-3 w-px shrink-0 bg-border/70"
                  />
                  <a
                    className={valueActionClass}
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label={lookupLabel}
                    title={lookupLabel}
                  >
                    <ExternalLink aria-hidden="true" className="size-3.5" />
                  </a>
                </>
              )}
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </span>
  );
}

export function DestinationValue({
  domain,
  ip,
  className,
}: {
  domain?: string | null;
  ip: string;
  className?: string;
}) {
  return (
    <div className={className}>
      {domain && (
        <div>
          <LookupValue value={domain} kind="domain" />
        </div>
      )}
      <LookupValue
        value={ip}
        kind="ip"
        className={domain ? "text-[10px] text-foreground-muted" : undefined}
      />
    </div>
  );
}
