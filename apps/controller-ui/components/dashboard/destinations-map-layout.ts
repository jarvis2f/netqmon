import { formatBytes, formatIdentifier } from "@/lib/formatters";
import type { DestinationSummary } from "@/lib/network-types";

export interface Point {
  x: number;
  y: number;
}

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface BezierCurve {
  p0: Point;
  p1: Point;
  p2: Point;
}

export interface MapHub {
  id: string;
  lat: number;
  lng: number;
  x: number;
  y: number;
  items: DestinationSummary[];
  downloadBytes: number;
  uploadBytes: number;
  totalBytes: number;
  flowCount: number;
  primaryCountryCode: string | null;
  primaryCountryName: string | null;
  primaryCity: string | null;
  countryCount: number;
  label: string;
  radius: number;
  hasMultipleLocations: boolean;
}

export interface PlacedLabel {
  hubId: string;
  x: number;
  y: number;
  width: number;
  height: number;
  title: string;
  metric: string;
  anchorX: number;
  anchorY: number;
  connectX: number;
  connectY: number;
  showLeader: boolean;
  priority: "active" | "normal";
}

export function bezierPoint(c: BezierCurve, t: number): Point {
  const u = 1 - t;
  return {
    x: u * u * c.p0.x + 2 * u * t * c.p1.x + t * t * c.p2.x,
    y: u * u * c.p0.y + 2 * u * t * c.p1.y + t * t * c.p2.y,
  };
}

export function curvePath(c: BezierCurve): string {
  return `M ${c.p0.x.toFixed(1)} ${c.p0.y.toFixed(1)} Q ${c.p1.x.toFixed(1)} ${c.p1.y.toFixed(1)} ${c.p2.x.toFixed(1)} ${c.p2.y.toFixed(1)}`;
}

/**
 * Builds an upward-arching quadratic bezier curve between origin and destination.
 * Longer routes arch higher so transcontinental corridors separate naturally.
 */
export function buildHubCurve(
  origin: Point,
  dest: Point,
  spreadIndex = 0,
): BezierCurve | null {
  const dx = dest.x - origin.x;
  const dy = dest.y - origin.y;
  const dist = Math.hypot(dx, dy);
  if (dist < 10) return null;

  const mx = (origin.x + dest.x) / 2;
  const my = (origin.y + dest.y) / 2;

  // Pick the perpendicular normal that arches poleward (upward in screen Y).
  let nx = -dy / dist;
  let ny = dx / dist;
  if (ny > 0 || (Math.abs(ny) < 0.05 && nx < 0)) {
    nx = -nx;
    ny = -ny;
  }

  const baseBend = Math.min(104, Math.max(20, dist * 0.17));
  const spreadOffset = (spreadIndex % 3) * 6;
  const bend = baseBend + spreadOffset;

  return {
    p0: origin,
    p1: { x: mx + nx * bend, y: my + ny * bend },
    p2: dest,
  };
}

export function itemDisplayName(item: DestinationSummary): string {
  return (
    item.application_name ||
    (item.application && item.application !== "unknown"
      ? formatIdentifier(item.application)
      : null) ||
    item.domain ||
    item.city ||
    item.country_name ||
    item.remote_ip
  );
}

function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

function estimateTextWidth(
  text: string,
  latinPx: number,
  cjkPx: number,
): number {
  let width = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    width += code >= 0x2e80 ? cjkPx : latinPx;
  }
  return width;
}

function clusterRadiiForZoom(zoom: number): {
  sameCountry: number;
  crossCountry: number;
} {
  if (zoom <= 2.8) return { sameCountry: 48, crossCountry: 30 };
  if (zoom <= 4.2) return { sameCountry: 38, crossCountry: 24 };
  if (zoom <= 6) return { sameCountry: 28, crossCountry: 18 };
  if (zoom <= 8) return { sameCountry: 20, crossCountry: 14 };
  return { sameCountry: 12, crossCountry: 10 };
}

interface RawCluster {
  anchor: DestinationSummary;
  anchorPoint: Point;
  items: DestinationSummary[];
  weightedLat: number;
  weightedLng: number;
  totalWeight: number;
  downloadBytes: number;
  uploadBytes: number;
  flowCount: number;
}

/**
 * Aggregates geolocated destinations into zoom-aware screen-space hubs.
 * Items are processed largest-traffic-first so major destinations anchor hubs deterministically.
 */
export function buildMapHubs(
  items: DestinationSummary[],
  project: (lat: number, lng: number) => Point,
  zoom: number,
): MapHub[] {
  if (!items.length) return [];

  const sorted = [...items].sort(
    (a, b) =>
      b.download_bytes + b.upload_bytes - (a.download_bytes + a.upload_bytes) ||
      a.remote_ip.localeCompare(b.remote_ip),
  );

  const radii = clusterRadiiForZoom(zoom);
  const clusters: RawCluster[] = [];

  for (const item of sorted) {
    if (item.latitude === null || item.longitude === null) continue;
    const pt = project(item.latitude, item.longitude);
    const bytes = item.download_bytes + item.upload_bytes;
    const weight = Math.max(bytes, 1);

    let matched: RawCluster | null = null;
    let bestDist = Infinity;

    for (const cluster of clusters) {
      const dist = Math.hypot(
        pt.x - cluster.anchorPoint.x,
        pt.y - cluster.anchorPoint.y,
      );
      const sameCountry =
        Boolean(item.country_code) &&
        item.country_code === cluster.anchor.country_code;
      const threshold = sameCountry ? radii.sameCountry : radii.crossCountry;

      if (dist <= threshold && dist < bestDist) {
        bestDist = dist;
        matched = cluster;
      }
    }

    if (matched) {
      matched.items.push(item);
      matched.weightedLat += item.latitude * weight;
      matched.weightedLng += item.longitude * weight;
      matched.totalWeight += weight;
      matched.downloadBytes += item.download_bytes;
      matched.uploadBytes += item.upload_bytes;
      matched.flowCount += item.flow_count;
    } else {
      clusters.push({
        anchor: item,
        anchorPoint: pt,
        items: [item],
        weightedLat: item.latitude * weight,
        weightedLng: item.longitude * weight,
        totalWeight: weight,
        downloadBytes: item.download_bytes,
        uploadBytes: item.upload_bytes,
        flowCount: item.flow_count,
      });
    }
  }

  const maxTraffic = Math.max(
    ...clusters.map((c) => c.downloadBytes + c.uploadBytes),
    1,
  );

  return clusters
    .map((cluster) => {
      const lat = cluster.weightedLat / cluster.totalWeight;
      const lng = cluster.weightedLng / cluster.totalWeight;
      const pt = project(lat, lng);
      const totalBytes = cluster.downloadBytes + cluster.uploadBytes;
      const ratio = Math.max(0, Math.min(1, totalBytes / maxTraffic));

      // Dominant country & city summary for cluster labeling.
      const countryTotals = new Map<
        string,
        { code: string; name: string; bytes: number }
      >();
      const cities = new Set<string>();
      let hasMultipleLocations = false;
      const firstLat = cluster.items[0]?.latitude ?? lat;
      const firstLng = cluster.items[0]?.longitude ?? lng;

      for (const item of cluster.items) {
        if (
          item.latitude !== null &&
          item.longitude !== null &&
          (Math.abs(item.latitude - firstLat) > 0.08 ||
            Math.abs(item.longitude - firstLng) > 0.08)
        ) {
          hasMultipleLocations = true;
        }
        if (item.city) cities.add(item.city);
        const code = item.country_code || "ZZ";
        const name = item.country_name || item.country_code || "";
        const existing = countryTotals.get(code);
        const b = item.download_bytes + item.upload_bytes;
        if (existing) {
          existing.bytes += b;
          if (!existing.name && name) existing.name = name;
        } else {
          countryTotals.set(code, { code, name, bytes: b });
        }
      }

      const rankedCountries = [...countryTotals.values()].sort(
        (a, b) => b.bytes - a.bytes,
      );
      const topCountry = rankedCountries[0];
      const primaryCountryCode =
        topCountry && topCountry.code !== "ZZ"
          ? topCountry.code
          : cluster.anchor.country_code;
      const primaryCountryName =
        topCountry?.name ||
        cluster.anchor.country_name ||
        cluster.anchor.country_code;
      const primaryCity =
        cities.size === 1 ? [...cities][0] : cluster.anchor.city;
      const countryCount = rankedCountries.filter(
        (c) => c.code !== "ZZ",
      ).length;

      let label: string;
      if (cluster.items.length === 1) {
        label = truncateText(itemDisplayName(cluster.anchor), 18);
      } else if (cities.size === 1 && primaryCity) {
        label = truncateText(primaryCity, 16);
      } else if (primaryCountryName) {
        label =
          countryCount > 1
            ? `${truncateText(primaryCountryName, 12)} +${countryCount - 1}`
            : truncateText(primaryCountryName, 16);
      } else {
        label = truncateText(itemDisplayName(cluster.anchor), 16);
      }

      const radius =
        cluster.items.length > 1
          ? 8.5 + Math.pow(ratio, 0.4) * 8.5
          : 5.5 + Math.pow(ratio, 0.4) * 5.5;

      return {
        id: `hub:${cluster.anchor.remote_ip}`,
        lat,
        lng,
        x: pt.x,
        y: pt.y,
        items: cluster.items,
        downloadBytes: cluster.downloadBytes,
        uploadBytes: cluster.uploadBytes,
        totalBytes,
        flowCount: cluster.flowCount,
        primaryCountryCode,
        primaryCountryName,
        primaryCity,
        countryCount,
        label,
        radius,
        hasMultipleLocations,
      };
    })
    .sort((a, b) => b.totalBytes - a.totalBytes);
}

function intersects(a: Rect, b: Rect, pad = 0): boolean {
  return !(
    a.x + a.width + pad <= b.x ||
    b.x + b.width + pad <= a.x ||
    a.y + a.height + pad <= b.y ||
    b.y + b.height + pad <= a.y
  );
}

/**
 * Places non-overlapping pill labels around top traffic hubs and active focus hubs.
 */
export function layoutHubLabels({
  hubs,
  width,
  height,
  originPoint,
  activeHubId,
  selectedHubId,
  blockedRects,
  maxLabels,
}: {
  hubs: MapHub[];
  width: number;
  height: number;
  originPoint: Point | null;
  activeHubId: string | null;
  selectedHubId: string | null;
  blockedRects: Rect[];
  maxLabels?: number;
}): PlacedLabel[] {
  if (!hubs.length || width < 160 || height < 160) return [];

  const limit = maxLabels ?? (width >= 1040 ? 9 : width >= 680 ? 7 : 4);
  const occupied: Rect[] = [...blockedRects];

  // Reserve dot hitboxes so labels never cover bubbles or the gateway marker.
  if (originPoint) {
    occupied.push({
      x: originPoint.x - 14,
      y: originPoint.y - 14,
      width: 28,
      height: 28,
    });
  }
  for (const hub of hubs) {
    const r = hub.radius + 3;
    occupied.push({
      x: hub.x - r,
      y: hub.y - r,
      width: r * 2,
      height: r * 2,
    });
  }

  // Prioritize selected & hovered hubs, then highest traffic hubs.
  const ordered: Array<{ hub: MapHub; priority: "active" | "normal" }> = [];
  const seen = new Set<string>();
  for (const id of [selectedHubId, activeHubId]) {
    if (!id || seen.has(id)) continue;
    const found = hubs.find((h) => h.id === id);
    if (found) {
      ordered.push({ hub: found, priority: "active" });
      seen.add(id);
    }
  }
  for (const hub of hubs) {
    if (seen.has(hub.id)) continue;
    ordered.push({ hub, priority: "normal" });
  }

  const placed: PlacedLabel[] = [];
  const margin = 10;
  const pillHeight = 23;

  for (const { hub, priority } of ordered) {
    if (priority === "normal" && placed.length >= limit) break;
    if (
      hub.x < -12 ||
      hub.x > width + 12 ||
      hub.y < -12 ||
      hub.y > height + 12
    ) {
      continue;
    }

    const title = hub.label;
    const metric = formatBytes(hub.totalBytes);
    const titleW = estimateTextWidth(title, 5.8, 11.2);
    const metricW = estimateTextWidth(metric, 5.8, 10);
    const pillWidth = Math.min(
      212,
      Math.max(72, Math.ceil(titleW + metricW + 24)),
    );

    const gap = hub.radius + 9;
    const diagGap = hub.radius + 11;

    const candidates: Array<{
      x: number;
      y: number;
      cx: number;
      cy: number;
      diagonal: boolean;
    }> = [
      // Right
      {
        x: hub.x + gap,
        y: hub.y - pillHeight / 2,
        cx: hub.x + gap,
        cy: hub.y,
        diagonal: false,
      },
      // Top
      {
        x: hub.x - pillWidth / 2,
        y: hub.y - gap - pillHeight,
        cx: hub.x,
        cy: hub.y - gap,
        diagonal: false,
      },
      // Bottom
      {
        x: hub.x - pillWidth / 2,
        y: hub.y + gap,
        cx: hub.x,
        cy: hub.y + gap,
        diagonal: false,
      },
      // Left
      {
        x: hub.x - gap - pillWidth,
        y: hub.y - pillHeight / 2,
        cx: hub.x - gap,
        cy: hub.y,
        diagonal: false,
      },
      // Top-right
      {
        x: hub.x + diagGap,
        y: hub.y - diagGap - pillHeight,
        cx: hub.x + diagGap,
        cy: hub.y - diagGap - pillHeight / 2,
        diagonal: true,
      },
      // Bottom-right
      {
        x: hub.x + diagGap,
        y: hub.y + diagGap,
        cx: hub.x + diagGap,
        cy: hub.y + diagGap + pillHeight / 2,
        diagonal: true,
      },
      // Top-left
      {
        x: hub.x - diagGap - pillWidth,
        y: hub.y - diagGap - pillHeight,
        cx: hub.x - diagGap,
        cy: hub.y - diagGap - pillHeight / 2,
        diagonal: true,
      },
      // Bottom-left
      {
        x: hub.x - diagGap - pillWidth,
        y: hub.y + diagGap,
        cx: hub.x - diagGap,
        cy: hub.y + diagGap + pillHeight / 2,
        diagonal: true,
      },
    ];

    for (const candidate of candidates) {
      const rect: Rect = {
        x: candidate.x,
        y: candidate.y,
        width: pillWidth,
        height: pillHeight,
      };
      if (
        rect.x < margin ||
        rect.y < margin ||
        rect.x + rect.width > width - margin ||
        rect.y + rect.height > height - margin
      ) {
        continue;
      }

      const collides = occupied.some((box) => intersects(rect, box, 5));
      if (!collides) {
        occupied.push(rect);
        placed.push({
          hubId: hub.id,
          x: rect.x,
          y: rect.y,
          width: rect.width,
          height: rect.height,
          title,
          metric,
          anchorX: hub.x,
          anchorY: hub.y,
          connectX: candidate.cx,
          connectY: candidate.cy,
          showLeader: candidate.diagonal,
          priority,
        });
        break;
      }
    }
  }

  return placed;
}
