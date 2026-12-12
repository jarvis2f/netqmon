"use client";

import { useEffect, useState } from "react";
import { Check, Copy, ExternalLink, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { buttonVariants } from "@/components/ui/button";
import { copyText } from "@/lib/clipboard";
import { cn } from "@/lib/utils";

const actionClass = buttonVariants({
  variant: "ghost",
  size: "icon-xs",
  className:
    "text-foreground-muted hover:text-foreground pointer-coarse:size-8",
});

export function LookupValue({
  value,
  href,
  className,
}: {
  value: string;
  href?: string;
  className?: string;
}) {
  const t = useTranslations("common.actions");
  const [copyResult, setCopyResult] = useState<{
    value: string;
    ok: boolean;
  } | null>(null);

  useEffect(() => {
    if (!copyResult) return;
    const timer = setTimeout(() => setCopyResult(null), 2000);
    return () => clearTimeout(timer);
  }, [copyResult]);

  const result = copyResult?.value === value ? copyResult : null;
  const status = result ? t(result.ok ? "copied" : "copyFailed") : "";
  const CopyIcon = result ? (result.ok ? Check : X) : Copy;

  return (
    <span
      className={cn(
        "inline-flex max-w-full min-w-0 items-center align-middle",
        className,
      )}
      onClick={(event) => event.stopPropagation()}
    >
      <span className="cursor-text truncate select-text" title={value}>
        {value}
      </span>
      <button
        type="button"
        className={actionClass}
        aria-label={t("copyValue", { value })}
        title={status || t("copy")}
        onClick={async () =>
          setCopyResult({ value, ok: await copyText(value) })
        }
      >
        <CopyIcon
          aria-hidden="true"
          className={cn(
            "size-3",
            result && (result.ok ? "text-success" : "text-destructive"),
          )}
        />
      </button>
      {href && (
        <a
          className={actionClass}
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          aria-label={t("lookUpValue", { value })}
          title={t("lookUpValue", { value })}
        >
          <ExternalLink aria-hidden="true" className="size-3" />
        </a>
      )}
      <span role="status" className="sr-only">
        {status}
      </span>
    </span>
  );
}
