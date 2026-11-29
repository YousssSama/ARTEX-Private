"use client";

import * as React from "react";

import { ExternalLinkIcon, RadarIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { httpHref } from "@/lib/http-href";
import type { SurfaceDiffResult, SurfaceItem } from "@/lib/types";
import { cn } from "@/lib/utils";

// Fresh-surface panel for the assets page: shows what newly appeared on a
// company's attack surface since a baseline (new subdomains / services /
// endpoints / hosts, new params on known endpoints, new open ports), so a
// continuous workflow can jump on fresh, least-duplicated surface fast.

const PERIODS: { value: string; label: () => string }[] = [
  { value: "24h", label: () => t("Last 24 hours") },
  { value: "168h", label: () => t("Last 7 days") },
  { value: "720h", label: () => t("Last 30 days") },
];

const CATEGORY_ORDER = ["root_domain", "subdomain", "ip", "service", "endpoint", "app", "other"];

function categoryLabel(category: string): string {
  switch (category) {
    case "root_domain":
      return t("New root domains");
    case "subdomain":
      return t("New subdomains");
    case "ip":
      return t("New hosts");
    case "service":
      return t("New services");
    case "endpoint":
      return t("New endpoints");
    case "app":
      return t("New apps");
    default:
      return t("New assets");
  }
}

// firstUrl pulls an http(s) URL out of an item label ("GET https://…" or a bare
// service URL) so the row can link to the live asset.
function firstUrl(label: string): string | undefined {
  const m = label.match(/https?:\/\/\S+/);
  return m ? httpHref(m[0]) : undefined;
}

function groupByCategory(items: SurfaceItem[]): Map<string, SurfaceItem[]> {
  const out = new Map<string, SurfaceItem[]>();
  for (const it of items) {
    const list = out.get(it.category) ?? [];
    list.push(it);
    out.set(it.category, list);
  }
  return out;
}

function SurfaceRow({ label }: { label: string }) {
  const href = firstUrl(label);
  if (href) {
    return (
      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="group flex items-center gap-1.5 break-all font-mono text-xs text-foreground hover:text-primary hover:underline"
      >
        {label}
        <ExternalLinkIcon className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-70" />
      </a>
    );
  }
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(label).then(
          () => toast.success(t("Copied to clipboard")),
          () => toast.error(t("Copy failed")),
        );
      }}
      className="block break-all text-left font-mono text-xs text-foreground hover:text-primary"
      title={t("Copy to clipboard")}
    >
      {label}
    </button>
  );
}

export function SurfaceDiffSheet({ companyId }: { companyId: number | null }) {
  const [open, setOpen] = React.useState(false);
  const [since, setSince] = React.useState("168h");
  const [loading, setLoading] = React.useState(false);
  const [result, setResult] = React.useState<SurfaceDiffResult | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    if (!companyId) {
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const r = await api.surfaceDiff(companyId, since);
      setResult(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setResult(null);
    } finally {
      setLoading(false);
    }
  }, [companyId, since]);

  // Load (and reload on period change) whenever the sheet is open.
  React.useEffect(() => {
    if (open && companyId) {
      void load();
    }
  }, [open, companyId, load]);

  const delta = result?.delta;
  // Go marshals empty slices as null, so coalesce before indexing — otherwise a
  // "nothing new" result (null arrays) would crash the panel.
  const newItems = delta?.new ?? [];
  const newParams = delta?.new_params ?? [];
  const newPorts = delta?.new_ports ?? [];
  const totalNew = newItems.length + newParams.length + newPorts.length;
  const grouped = groupByCategory(newItems);

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button
          variant="outline"
          size="sm"
          disabled={!companyId}
          title={!companyId ? t("Select a company first") : undefined}
        >
          <RadarIcon className="size-4" /> {t("Fresh surface")}
        </Button>
      </SheetTrigger>
      <SheetContent side="right" className="flex w-full flex-col gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{t("Fresh attack surface")}</SheetTitle>
          <SheetDescription>{t("What newly appeared on this company's surface since the baseline.")}</SheetDescription>
        </SheetHeader>

        <div className="flex items-center gap-2 px-4 py-3">
          <Select value={since} onValueChange={setSince}>
            <SelectTrigger className="h-8 w-40 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PERIODS.map((p) => (
                <SelectItem key={p.value} value={p.value}>
                  {p.label()}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading || !companyId}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} /> {t("Refresh")}
          </Button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-6">
          {!companyId && <p className="text-sm text-muted-foreground">{t("Select a company first")}</p>}
          {error && <p className="text-sm text-destructive">{error}</p>}
          {companyId && !error && delta && (
            <>
              <div className="mb-4 flex flex-wrap gap-2">
                <Badge variant="secondary">{t("{count} new assets", { count: newItems.length })}</Badge>
                <Badge variant="secondary">{t("{count} endpoints with new params", { count: newParams.length })}</Badge>
                <Badge variant="secondary">{t("{count} hosts with new ports", { count: newPorts.length })}</Badge>
              </div>

              {totalNew === 0 && <p className="text-sm text-muted-foreground">{t("No surface change detected.")}</p>}

              {CATEGORY_ORDER.map((cat) => {
                const items = grouped.get(cat);
                if (!items || items.length === 0) {
                  return null;
                }
                return (
                  <section key={cat} className="mb-4">
                    <h3 className="mb-1.5 text-xs font-semibold text-muted-foreground">
                      {categoryLabel(cat)} ({items.length})
                    </h3>
                    <ul className="space-y-1">
                      {items.map((it) => (
                        <li key={it.key}>
                          <SurfaceRow label={it.label} />
                        </li>
                      ))}
                    </ul>
                  </section>
                );
              })}

              {newParams.length > 0 && (
                <section className="mb-4">
                  <h3 className="mb-1.5 text-xs font-semibold text-muted-foreground">
                    {t("New parameters on known endpoints")} ({newParams.length})
                  </h3>
                  <ul className="space-y-1.5">
                    {newParams.map((p) => (
                      <li key={p.endpoint} className="text-xs">
                        <SurfaceRow label={p.endpoint} />
                        <div className="mt-0.5 flex flex-wrap gap-1">
                          {p.params.map((name) => (
                            <Badge key={name} variant="outline" className="font-mono text-[10px]">
                              {name}
                            </Badge>
                          ))}
                        </div>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {newPorts.length > 0 && (
                <section className="mb-4">
                  <h3 className="mb-1.5 text-xs font-semibold text-muted-foreground">
                    {t("New open ports on known hosts")} ({newPorts.length})
                  </h3>
                  <ul className="space-y-1.5">
                    {newPorts.map((p) => (
                      <li key={p.host} className="text-xs">
                        <span className="font-mono text-foreground">{p.host}</span>
                        <div className="mt-0.5 flex flex-wrap gap-1">
                          {p.ports.map((port) => (
                            <Badge key={port} variant="outline" className="font-mono text-[10px]">
                              {port}
                            </Badge>
                          ))}
                        </div>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {result?.truncated && (
                <p className="mt-2 text-xs text-muted-foreground">{t("Results truncated; narrow the period.")}</p>
              )}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
