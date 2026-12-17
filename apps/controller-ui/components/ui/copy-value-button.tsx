"use client";

import { useEffect, useState } from "react";
import { Check, Copy, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { buttonVariants } from "@/components/ui/button";
import { copyText } from "@/lib/clipboard";
import { cn } from "@/lib/utils";

export const valueActionClass = buttonVariants({
  variant: "ghost",
  size: "icon-sm",
  className:
    "text-foreground-muted hover:text-foreground pointer-coarse:size-11",
});

export function CopyValueButton({
  value,
  label = value,
  showLabel = false,
}: {
  value: string;
  label?: string;
  showLabel?: boolean;
}) {
  const t = useTranslations("common.actions");
  const [copyResult, setCopyResult] = useState<{
    value: string;
    ok: boolean;
  } | null>(null);

  useEffect(() => {
    if (!copyResult) return;
    const timeout = setTimeout(() => setCopyResult(null), 2000);
    return () => clearTimeout(timeout);
  }, [copyResult]);

  const result = copyResult?.value === value ? copyResult : null;
  const status = result ? t(result.ok ? "copied" : "copyFailed") : "";
  const Icon = result ? (result.ok ? Check : X) : Copy;
  return (
    <>
      <button
        type="button"
        className={cn(
          valueActionClass,
          showLabel && "w-auto gap-1 px-2 text-xs pointer-coarse:w-auto",
        )}
        aria-label={t("copyValue", { value: label })}
        title={status || t("copy")}
        onClick={async () => {
          setCopyResult({ value, ok: await copyText(value) });
        }}
      >
        <Icon
          aria-hidden="true"
          className={cn(
            "size-3.5",
            result && (result.ok ? "text-success" : "text-destructive"),
          )}
        />
        {showLabel && t(result?.ok ? "copied" : "copy")}
      </button>
      <span role="status" className="sr-only">
        {status}
      </span>
    </>
  );
}
