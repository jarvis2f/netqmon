"use client";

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
      className={cn(
        "inline-flex max-w-full min-w-0 items-center gap-1 align-middle pointer-coarse:gap-2",
        className,
      )}
      onClick={(event) => event.stopPropagation()}
    >
      <span
        className={cn(
          "cursor-text truncate select-text",
          kind === "ip" && "font-mono tabular-nums",
        )}
        title={value}
      >
        {value}
      </span>
      <CopyValueButton value={value} />
      {href && (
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
      )}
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
