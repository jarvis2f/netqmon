"use client";

import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { useTranslations } from "use-intl";
import {
  ArrowDown,
  ArrowUp,
  ChevronRight,
  Loader2,
  Maximize2,
  Minus,
  Pause,
  Play,
  Plus,
  X,
  ZoomIn,
} from "lucide-react";
import { formatBytes, formatPackets } from "@/lib/formatters";
import type { DestinationSummary } from "@/lib/network-types";
import { CountryFlag } from "@/components/icons/country-flag";
import { useTheme } from "@/components/theme-provider";
import { useAnimationActivity } from "@/hooks/use-animation-activity";
import { cn } from "@/lib/utils";
import {
  bezierPoint,
  buildHubCurve,
  buildMapHubs,
  curvePath,
  itemDisplayName,
  layoutHubLabels,
  type BezierCurve,
  type MapHub,
  type Point,
  type Rect,
} from "./destinations-map-layout";

const SVG_NS = "http://www.w3.org/2000/svg";

type FlowDirection = "down" | "up";

interface Particle {
  el: SVGCircleElement;
  curve: BezierCurve;
  dir: FlowDirection;
  t: number;
  speed: number;
  throughput: number;
}

function progressAlongCurve(direction: FlowDirection, t: number): number {
  return direction === "up" ? t : 1 - t;
}

function placeParticle(p: Particle) {
  const pos = bezierPoint(p.curve, progressAlongCurve(p.dir, p.t));
  p.el.setAttribute("cx", pos.x.toFixed(1));
  p.el.setAttribute("cy", pos.y.toFixed(1));
  const alpha = 0.25 + 0.75 * Math.sin(Math.PI * p.t);
  p.el.setAttribute("fill-opacity", Math.max(0.2, alpha).toFixed(2));
}

export interface DestinationsMapProps {
  items: DestinationSummary[];
  onSelectDestination?: (ip: string) => void;
  loading?: boolean;
  className?: string;
  sourceGatewayName?: string;
  /**
   * Gateway coordinates resolved from the public address the agent reports.
   * `null` means the location is unknown: arcs are omitted rather than drawn
   * from a guessed origin.
   */
  sourceCoordinates: { lat: number; lng: number } | null;
  focusedCountryCode?: string | null;
  focusedCountryName?: string | null;
  onClearCountryFocus?: () => void;
}

interface ViewportSnapshot {
  width: number;
  height: number;
  zoom: number;
  originX: number;
  originY: number;
  paneX: number;
  paneY: number;
}

function fitMapToPoints(
  map: L.Map,
  points: Array<[number, number]>,
  options?: { animate?: boolean; rightInset?: number; maxZoom?: number },
) {
  if (!points.length) {
    map.setView([24, 22], 2, { animate: options?.animate ?? false });
    return;
  }
  if (points.length === 1) {
    map.setView(points[0], Math.min(options?.maxZoom ?? 5, 5), {
      animate: options?.animate ?? false,
    });
    return;
  }
  const bounds = L.latLngBounds(points);
  map.fitBounds(bounds, {
    paddingTopLeft: [56, 76],
    paddingBottomRight: [options?.rightInset ?? 56, 68],
    maxZoom: options?.maxZoom ?? 5,
    animate: options?.animate ?? false,
  });
}

export function DestinationsMap({
  items,
  onSelectDestination,
  loading = false,
  className = "",
  sourceGatewayName,
  sourceCoordinates,
  focusedCountryCode = null,
  focusedCountryName = null,
  onClearCountryFocus,
}: DestinationsMapProps) {
  const t = useTranslations("destinations");
  const tStatus = useTranslations("common.status");
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === "dark";

  const rootRef = useRef<HTMLDivElement | null>(null);
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapInstanceRef = useRef<L.Map | null>(null);
  const tileLayerRef = useRef<L.TileLayer | null>(null);
  const particlesGroupRef = useRef<SVGGElement | null>(null);
  const animFrameRef = useRef<number | null>(null);
  const particlesRef = useRef<Particle[]>([]);
  const lastTimeRef = useRef<number | null>(null);
  const userInteractedRef = useRef(false);
  const fittedSignatureRef = useRef<string>("");

  const [viewport, setViewport] = useState<ViewportSnapshot>({
    width: 0,
    height: 0,
    zoom: 2,
    originX: 0,
    originY: 0,
    paneX: 0,
    paneY: 0,
  });
  const [hoveredHubId, setHoveredHubId] = useState<string | null>(null);
  const [selectedHubId, setSelectedHubId] = useState<string | null>(null);
  const [motionPaused, setMotionPaused] = useState(false);

  const geolocatedItems = useMemo(() => {
    return items.filter(
      (item) =>
        item.latitude !== null &&
        item.longitude !== null &&
        Number.isFinite(item.latitude) &&
        Number.isFinite(item.longitude) &&
        (item.latitude !== 0 || item.longitude !== 0),
    );
  }, [items]);

  const validItems = useMemo(() => {
    if (!focusedCountryCode) return geolocatedItems;
    const normalized = focusedCountryCode.toUpperCase();
    return geolocatedItems.filter(
      (item) => item.country_code?.toUpperCase() === normalized,
    );
  }, [focusedCountryCode, geolocatedItems]);

  const syncViewport = useCallback((map: L.Map) => {
    const rect = map.getContainer().getBoundingClientRect();
    const pixelOrigin = map.getPixelOrigin();
    const mapPane = map.getPane("mapPane");
    const panePos = mapPane ? L.DomUtil.getPosition(mapPane) : L.point(0, 0);
    setViewport({
      width: rect.width,
      height: rect.height,
      zoom: map.getZoom(),
      originX: pixelOrigin.x,
      originY: pixelOrigin.y,
      paneX: panePos.x,
      paneY: panePos.y,
    });
  }, []);

  // Initialize Leaflet map once with custom controls disabled to avoid collisions.
  useEffect(() => {
    const container = mapContainerRef.current;
    if (!container || mapInstanceRef.current) return;

    const map = L.map(container, {
      zoomControl: false,
      attributionControl: false,
      worldCopyJump: true,
      minZoom: 2,
      maxZoom: 14,
      zoomSnap: 1,
      zoomDelta: 1,
      maxBounds: [
        [-82, -540],
        [85, 540],
      ],
      maxBoundsViscosity: 0.75,
    }).setView([24, 22], 2);

    L.control
      .attribution({
        position: "bottomright",
        prefix: false,
      })
      .addTo(map);

    mapInstanceRef.current = map;

    const onViewportChange = () => syncViewport(map);
    const onUserInteract = () => {
      userInteractedRef.current = true;
    };
    const onMapClick = () => {
      setSelectedHubId(null);
    };

    map.on("zoom move resize viewreset", onViewportChange);
    map.on("dragstart zoomstart", onUserInteract);
    map.on("click", onMapClick);

    const resizeObserver =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            map.invalidateSize({ pan: false });
            syncViewport(map);
          })
        : null;
    resizeObserver?.observe(container);

    const initFrame = requestAnimationFrame(() => syncViewport(map));

    return () => {
      cancelAnimationFrame(initFrame);
      resizeObserver?.disconnect();
      map.off("zoom move resize viewreset", onViewportChange);
      map.off("dragstart zoomstart", onUserInteract);
      map.off("click", onMapClick);
      map.remove();
      mapInstanceRef.current = null;
      tileLayerRef.current = null;
    };
  }, [syncViewport]);

  // Swap basemap tiles on theme change.
  useEffect(() => {
    const map = mapInstanceRef.current;
    if (!map) return;

    const tileUrl = isDark
      ? "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}"
      : "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}";

    if (tileLayerRef.current) {
      map.removeLayer(tileLayerRef.current);
    }

    const layer = L.tileLayer(tileUrl, {
      maxZoom: 16,
      attribution: '&copy; <a href="https://www.esri.com/">Esri</a>',
    }).addTo(map);

    tileLayerRef.current = layer;
  }, [isDark]);

  // Fit map bounds automatically on initial data load or when switching country focus.
  const fitAllVisible = useCallback(
    (animate: boolean) => {
      const map = mapInstanceRef.current;
      if (!map) return;
      const points: Array<[number, number]> = [];
      if (sourceCoordinates && !focusedCountryCode) {
        points.push([sourceCoordinates.lat, sourceCoordinates.lng]);
      }
      for (const item of validItems.slice(0, 60)) {
        if (item.latitude !== null && item.longitude !== null) {
          points.push([item.latitude, item.longitude]);
        }
      }
      fitMapToPoints(map, points, {
        animate,
        maxZoom: focusedCountryCode ? 6 : 4.5,
      });
    },
    [focusedCountryCode, sourceCoordinates, validItems],
  );

  useEffect(() => {
    const map = mapInstanceRef.current;
    if (!map || loading) return;

    const focusKey = `${focusedCountryCode ?? "all"}:${validItems.length}:${sourceCoordinates ? `${sourceCoordinates.lat.toFixed(1)},${sourceCoordinates.lng.toFixed(1)}` : "none"}`;
    if (focusedCountryCode) {
      if (fittedSignatureRef.current !== focusKey) {
        fittedSignatureRef.current = focusKey;
        fitAllVisible(true);
      }
      return;
    }

    if (!userInteractedRef.current && validItems.length > 0) {
      if (fittedSignatureRef.current !== focusKey) {
        fittedSignatureRef.current = focusKey;
        fitAllVisible(false);
      }
    }
  }, [
    fitAllVisible,
    focusedCountryCode,
    loading,
    sourceCoordinates,
    validItems.length,
  ]);

  // Project gateway origin and cluster destinations into zoom-aware hubs using pure EPSG:3857 math.
  const { originPoint, hubs, hubCurves } = useMemo(() => {
    if (viewport.width === 0 || viewport.height === 0) {
      return {
        originPoint: null as Point | null,
        hubs: [] as MapHub[],
        hubCurves: new Map<string, BezierCurve>(),
      };
    }

    const project = (lat: number, lng: number): Point => {
      const p = L.CRS.EPSG3857.latLngToPoint(L.latLng(lat, lng), viewport.zoom);
      return {
        x: p.x - viewport.originX + viewport.paneX,
        y: p.y - viewport.originY + viewport.paneY,
      };
    };

    const origin = sourceCoordinates
      ? project(sourceCoordinates.lat, sourceCoordinates.lng)
      : null;
    const computedHubs = buildMapHubs(validItems, project, viewport.zoom);
    const curves = new Map<string, BezierCurve>();

    if (origin) {
      computedHubs.forEach((hub, index) => {
        const curve = buildHubCurve(origin, { x: hub.x, y: hub.y }, index);
        if (curve) curves.set(hub.id, curve);
      });
    }

    return { originPoint: origin, hubs: computedHubs, hubCurves: curves };
  }, [sourceCoordinates, validItems, viewport]);

  const selectedHub = useMemo(() => {
    if (!selectedHubId) return null;
    return hubs.find((h) => h.id === selectedHubId) ?? null;
  }, [hubs, selectedHubId]);

  const hoveredHub = useMemo(() => {
    if (!hoveredHubId) return null;
    return hubs.find((h) => h.id === hoveredHubId) ?? null;
  }, [hubs, hoveredHubId]);

  const activeHubId = hoveredHub?.id ?? selectedHub?.id ?? null;

  const maxHubTraffic = useMemo(() => {
    if (!hubs.length) return 1;
    return Math.max(...hubs.map((h) => h.totalBytes), 1);
  }, [hubs]);

  // Compute collision-free pill labels avoiding HUD overlays & open inspector.
  const placedLabels = useMemo(() => {
    const { width, height } = viewport;
    if (!width || !height) return [];

    const blockedRects: Rect[] = [
      // Top-left title pill
      { x: 0, y: 0, width: Math.min(300, width * 0.45), height: 74 },
      // Top-right legend / filter pills
      {
        x: Math.max(0, width - Math.min(340, width * 0.5)),
        y: 0,
        width: Math.min(340, width * 0.5),
        height: 62,
      },
      // Bottom-left gateway badge
      { x: 0, y: Math.max(0, height - 60), width: 240, height: 60 },
      // Bottom-right custom map toolbar + attribution
      {
        x: Math.max(0, width - 210),
        y: Math.max(0, height - 76),
        width: 210,
        height: 76,
      },
    ];

    if (selectedHub && width >= 640) {
      const panelWidth = width >= 1024 ? 336 : 304;
      blockedRects.push({
        x: Math.max(0, width - panelWidth - 16),
        y: 52,
        width: panelWidth + 16,
        height: Math.max(0, height - 104),
      });
    }

    return layoutHubLabels({
      hubs,
      width,
      height,
      originPoint,
      activeHubId,
      selectedHubId: selectedHub?.id ?? null,
      blockedRects,
    });
  }, [activeHubId, hubs, originPoint, selectedHub, viewport]);

  const palette = useMemo(
    () =>
      isDark
        ? {
            download: "#38bdf8",
            upload: "#34d399",
            gateway: "#60a5fa",
            gatewayRing: "rgba(96, 165, 250, 0.22)",
            gatewayBorder: "#0b1220",
            arcTrack: "rgba(148, 163, 184, 0.16)",
            nodeRing: "#0b1220",
            labelBg: "rgba(15, 23, 42, 0.90)",
            labelBorder: "rgba(148, 163, 184, 0.24)",
            labelActiveBorder: "rgba(56, 189, 248, 0.72)",
            labelTitle: "#f1f5f9",
            labelMetric: "#94a3b8",
            leader: "rgba(148, 163, 184, 0.45)",
          }
        : {
            download: "#1688f8",
            upload: "#169b70",
            gateway: "#1688f8",
            gatewayRing: "rgba(22, 136, 248, 0.18)",
            gatewayBorder: "#ffffff",
            arcTrack: "rgba(100, 116, 139, 0.16)",
            nodeRing: "#ffffff",
            labelBg: "rgba(255, 255, 255, 0.94)",
            labelBorder: "rgba(203, 213, 225, 0.95)",
            labelActiveBorder: "rgba(22, 136, 248, 0.78)",
            labelTitle: "#0f172a",
            labelMetric: "#64748b",
            leader: "rgba(148, 163, 184, 0.6)",
          },
    [isDark],
  );

  // Build imperative particle dots grouped by hub so hover opacity updates without resetting motion.
  useEffect(() => {
    const group = particlesGroupRef.current;
    if (!group) return;
    group.innerHTML = "";
    particlesRef.current = [];

    if (!originPoint || hubs.length === 0) return;

    hubs.forEach((hub) => {
      const curve = hubCurves.get(hub.id);
      if (!curve) return;

      const hubGroup = document.createElementNS(SVG_NS, "g");
      hubGroup.setAttribute("data-particles-hub", hub.id);
      hubGroup.setAttribute("style", "transition: opacity 150ms ease;");
      group.appendChild(hubGroup);

      const total = Math.max(hub.totalBytes, 1);
      const ratio = Math.min(1, total / maxHubTraffic);
      const count = Math.max(2, Math.min(6, Math.round(ratio * 4) + 2));
      const dShare = hub.downloadBytes / total;
      const dCount =
        hub.downloadBytes > 0 ? Math.max(1, Math.round(count * dShare)) : 0;
      const uCount = hub.uploadBytes > 0 ? Math.max(1, count - dCount) : 0;

      for (let i = 0; i < dCount; i++) {
        const el = document.createElementNS(SVG_NS, "circle");
        el.setAttribute("r", "2.1");
        el.setAttribute("fill", palette.download);
        hubGroup.appendChild(el);
        const particle: Particle = {
          el,
          curve,
          dir: "down",
          t: (i + 0.25) / Math.max(dCount, 1),
          speed: 0.0001 + ratio * 0.00009,
          throughput: hub.downloadBytes,
        };
        particlesRef.current.push(particle);
        placeParticle(particle);
      }

      for (let i = 0; i < uCount; i++) {
        const el = document.createElementNS(SVG_NS, "circle");
        el.setAttribute("r", "1.9");
        el.setAttribute("fill", palette.upload);
        hubGroup.appendChild(el);
        const particle: Particle = {
          el,
          curve,
          dir: "up",
          t: (i + 0.5) / Math.max(uCount, 1),
          speed: 0.00009 + ratio * 0.00008,
          throughput: hub.uploadBytes,
        };
        particlesRef.current.push(particle);
        placeParticle(particle);
      }
    });
  }, [
    hubCurves,
    hubs,
    maxHubTraffic,
    originPoint,
    palette.download,
    palette.upload,
  ]);

  // Smoothly spotlight particle groups on hover/selection without resetting particle positions.
  useEffect(() => {
    const group = particlesGroupRef.current;
    if (!group) return;
    for (const child of Array.from(group.children)) {
      const id = child.getAttribute("data-particles-hub");
      const opacity = !activeHubId || id === activeHubId ? "1" : "0.14";
      child.setAttribute("opacity", opacity);
    }
  }, [activeHubId]);

  const animation = useAnimationActivity(rootRef);
  const animating =
    animation.visible && !animation.reducedMotion && !motionPaused;
  const frameInterval = 1_000 / (animation.compact ? 24 : 60);

  useEffect(() => {
    if (!animating) return;
    let active = true;
    let lastFrame = 0;
    lastTimeRef.current = null;

    const animate = (now: number) => {
      if (!active) return;
      if (lastFrame && now - lastFrame < frameInterval) {
        animFrameRef.current = requestAnimationFrame(animate);
        return;
      }
      lastFrame = now;
      const lastTime = lastTimeRef.current ?? now;
      const dt = Math.min(100, now - lastTime);
      lastTimeRef.current = now;

      for (const p of particlesRef.current) {
        const boost = 0.85 + Math.min(1.4, p.throughput / 250_000_000);
        p.t += dt * p.speed * boost;
        if (p.t > 1) p.t -= 1;
        placeParticle(p);
      }

      animFrameRef.current = requestAnimationFrame(animate);
    };

    animFrameRef.current = requestAnimationFrame(animate);

    return () => {
      active = false;
      if (animFrameRef.current) cancelAnimationFrame(animFrameRef.current);
    };
  }, [animating, frameInterval]);

  const handleHubActivate = useCallback(
    (hub: MapHub, event?: React.MouseEvent) => {
      event?.stopPropagation();
      if (hub.items.length === 1) {
        setSelectedHubId(null);
        onSelectDestination?.(hub.items[0].remote_ip);
        return;
      }
      const next = selectedHubId === hub.id ? null : hub.id;
      setSelectedHubId(next);
      // If the selected hub would be obscured by the right inspector on desktop, pan gently.
      if (next && viewport.width >= 640 && hub.x > viewport.width - 370) {
        const map = mapInstanceRef.current;
        if (map) {
          userInteractedRef.current = true;
          const shiftX = Math.max(
            0,
            hub.x - Math.max(140, viewport.width - 420),
          );
          if (shiftX > 16) {
            map.panBy([shiftX, 0], { animate: true, duration: 0.3 });
          }
        }
      }
    },
    [onSelectDestination, selectedHubId, viewport.width],
  );

  const handleZoomIntoHub = useCallback((hub: MapHub) => {
    const map = mapInstanceRef.current;
    if (!map) return;
    userInteractedRef.current = true;
    const points: Array<[number, number]> = [];
    for (const item of hub.items) {
      if (item.latitude !== null && item.longitude !== null) {
        points.push([item.latitude, item.longitude]);
      }
    }
    if (hub.hasMultipleLocations && points.length > 1) {
      fitMapToPoints(map, points, {
        animate: true,
        rightInset: 340,
        maxZoom: 8,
      });
    } else {
      map.setView([hub.lat, hub.lng], Math.min(map.getZoom() + 2, 10), {
        animate: true,
      });
    }
  }, []);

  const handleZoomIn = () => {
    const map = mapInstanceRef.current;
    if (!map) return;
    userInteractedRef.current = true;
    map.zoomIn(1);
  };

  const handleZoomOut = () => {
    const map = mapInstanceRef.current;
    if (!map) return;
    userInteractedRef.current = true;
    map.zoomOut(1);
  };

  const handleResetView = () => {
    userInteractedRef.current = false;
    fitAllVisible(true);
  };

  // Compute smart non-clipping tooltip position for hovered hub.
  const tooltipPos = useMemo(() => {
    if (!hoveredHub || hoveredHub.id === selectedHub?.id) return null;
    const tooltipW = 248;
    const tooltipH = 190;
    const rightLimit =
      selectedHub && viewport.width >= 640
        ? viewport.width - 348
        : viewport.width - 12;

    let left = hoveredHub.x + hoveredHub.radius + 14;
    if (left + tooltipW > rightLimit) {
      left = hoveredHub.x - hoveredHub.radius - tooltipW - 14;
    }
    left = Math.max(12, Math.min(left, Math.max(12, rightLimit - tooltipW)));

    let top = hoveredHub.y - 36;
    if (top + tooltipH > viewport.height - 16) {
      top = viewport.height - tooltipH - 16;
    }
    top = Math.max(64, top);

    return { left, top };
  }, [hoveredHub, selectedHub, viewport.height, viewport.width]);

  return (
    <div
      ref={rootRef}
      className={cn(
        "destinations-map-root relative isolate w-full overflow-hidden rounded-xl border border-border bg-[#eef2f6] dark:bg-[#0b1220]",
        className,
      )}
      style={{ height: "580px", minHeight: "480px" }}
    >
      <div
        ref={mapContainerRef}
        className={cn(
          "h-full w-full",
          isDark
            ? "destinations-map-tiles-dark"
            : "destinations-map-tiles-light",
        )}
      />

      {/* Interactive SVG Flow + Hub + Collision-Free Label Overlay */}
      <div className="pointer-events-none absolute inset-0 z-[450]">
        <svg
          className="h-full w-full overflow-visible"
          viewBox={
            viewport.width && viewport.height
              ? `0 0 ${viewport.width} ${viewport.height}`
              : undefined
          }
        >
          {/* Layer 1: Clean Hub Flow Arcs */}
          <g data-layer="arcs">
            {originPoint &&
              hubs.map((hub) => {
                const curve = hubCurves.get(hub.id);
                if (!curve) return null;
                const ratio = Math.min(1, hub.totalBytes / maxHubTraffic);
                const isActive = activeHubId === hub.id;
                const isDimmed = Boolean(activeHubId && !isActive);
                const uploadDominant =
                  hub.uploadBytes > hub.downloadBytes * 1.15;
                const strokeColor = uploadDominant
                  ? palette.upload
                  : palette.download;
                const strokeWidth = 1.4 + Math.pow(ratio, 0.5) * 3.0;
                const d = curvePath(curve);

                return (
                  <g
                    key={`arc:${hub.id}`}
                    style={{
                      opacity: isDimmed ? 0.14 : isActive ? 1 : 0.78,
                      transition: "opacity 160ms ease",
                    }}
                  >
                    {isActive && (
                      <path
                        d={d}
                        fill="none"
                        stroke={strokeColor}
                        strokeOpacity={isDark ? 0.24 : 0.18}
                        strokeWidth={strokeWidth + 6}
                        strokeLinecap="round"
                      />
                    )}
                    <path
                      d={d}
                      fill="none"
                      stroke={palette.arcTrack}
                      strokeWidth={strokeWidth + 1.2}
                      strokeLinecap="round"
                    />
                    <path
                      d={d}
                      fill="none"
                      stroke={strokeColor}
                      strokeOpacity={isActive ? 0.92 : 0.42 + ratio * 0.35}
                      strokeWidth={isActive ? strokeWidth + 0.6 : strokeWidth}
                      strokeLinecap="round"
                    />
                  </g>
                );
              })}
          </g>

          {/* Layer 2: Animated Directional Flow Particles (imperative rAF) */}
          <g ref={particlesGroupRef} data-layer="particles" />

          {/* Layer 3: Gateway Origin Node */}
          {originPoint && (
            <g data-layer="origin">
              <circle
                cx={originPoint.x}
                cy={originPoint.y}
                r={15}
                fill={palette.gatewayRing}
                stroke={palette.gateway}
                strokeOpacity={0.45}
                strokeWidth={1.25}
              />
              <circle
                cx={originPoint.x}
                cy={originPoint.y}
                r={5.5}
                fill={palette.gateway}
                stroke={palette.gatewayBorder}
                strokeWidth={2}
                data-origin="gateway"
              />
            </g>
          )}

          {/* Layer 4: Proportional Hub Bubbles */}
          <g data-layer="hubs">
            {[...hubs].reverse().map((hub) => {
              const isActive = activeHubId === hub.id;
              const isSelected = selectedHub?.id === hub.id;
              const isDimmed = Boolean(activeHubId && !isActive);
              const uploadDominant = hub.uploadBytes > hub.downloadBytes * 1.15;
              const fillColor = uploadDominant
                ? palette.upload
                : palette.download;
              const isCluster = hub.items.length > 1;
              const singleIp =
                hub.items.length === 1 ? hub.items[0].remote_ip : undefined;

              return (
                <g
                  key={hub.id}
                  data-hub-id={hub.id}
                  data-hub-count={hub.items.length}
                  style={{
                    opacity: isDimmed ? 0.35 : 1,
                    transition: "opacity 160ms ease",
                  }}
                >
                  {/* Soft ambient ring */}
                  <circle
                    cx={hub.x}
                    cy={hub.y}
                    r={hub.radius + (isActive ? 6 : 3.5)}
                    fill={fillColor}
                    fillOpacity={isActive ? 0.22 : 0.12}
                    stroke={fillColor}
                    strokeOpacity={isSelected ? 0.85 : isActive ? 0.55 : 0.22}
                    strokeWidth={isSelected ? 1.75 : 1}
                  />
                  {/* Main interactive hub dot */}
                  <circle
                    cx={hub.x}
                    cy={hub.y}
                    r={isActive ? hub.radius + 1 : hub.radius}
                    fill={fillColor}
                    stroke={palette.nodeRing}
                    strokeWidth={2}
                    data-ip={singleIp}
                    role="button"
                    tabIndex={0}
                    aria-label={`${hub.label} ${formatBytes(hub.totalBytes)}`}
                    className="focus:outline-none"
                    style={{ pointerEvents: "auto", cursor: "pointer" }}
                    onMouseEnter={() => setHoveredHubId(hub.id)}
                    onMouseLeave={() =>
                      setHoveredHubId((current) =>
                        current === hub.id ? null : current,
                      )
                    }
                    onClick={(e) => handleHubActivate(hub, e)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        handleHubActivate(hub);
                      }
                    }}
                  />
                  {/* Endpoint count badge inside multi-destination cluster */}
                  {isCluster && (
                    <text
                      x={hub.x}
                      y={hub.y + 0.5}
                      textAnchor="middle"
                      dominantBaseline="central"
                      fill="#ffffff"
                      fontSize={hub.radius >= 12 ? "10" : "9"}
                      fontWeight="700"
                      style={{
                        pointerEvents: "none",
                        userSelect: "none",
                        fontVariantNumeric: "tabular-nums",
                      }}
                    >
                      {hub.items.length > 99 ? "99+" : hub.items.length}
                    </text>
                  )}
                </g>
              );
            })}
          </g>

          {/* Layer 5: Collision-Free Pill Labels */}
          <g data-layer="labels">
            {placedLabels.map((lbl) => {
              const hub = hubs.find((h) => h.id === lbl.hubId);
              if (!hub) return null;
              const isActive = activeHubId === lbl.hubId;
              const isDimmed = Boolean(activeHubId && !isActive);

              return (
                <g
                  key={`label:${lbl.hubId}`}
                  data-label-hub={lbl.hubId}
                  style={{
                    opacity: isDimmed ? 0.25 : 1,
                    transition: "opacity 160ms ease",
                    pointerEvents: "auto",
                    cursor: "pointer",
                  }}
                  onMouseEnter={() => setHoveredHubId(hub.id)}
                  onMouseLeave={() =>
                    setHoveredHubId((current) =>
                      current === hub.id ? null : current,
                    )
                  }
                  onClick={(e) => handleHubActivate(hub, e)}
                >
                  {lbl.showLeader && (
                    <line
                      x1={lbl.anchorX}
                      y1={lbl.anchorY}
                      x2={lbl.connectX}
                      y2={lbl.connectY}
                      stroke={palette.leader}
                      strokeWidth={1}
                      strokeDasharray="2 2"
                    />
                  )}
                  <rect
                    x={lbl.x}
                    y={lbl.y}
                    width={lbl.width}
                    height={lbl.height}
                    rx={6}
                    ry={6}
                    fill={palette.labelBg}
                    stroke={
                      isActive ? palette.labelActiveBorder : palette.labelBorder
                    }
                    strokeWidth={isActive ? 1.25 : 1}
                  />
                  <text
                    x={lbl.x + 8}
                    y={lbl.y + lbl.height / 2 + 0.5}
                    dominantBaseline="central"
                    fill={palette.labelTitle}
                    fontSize="11"
                    fontWeight="600"
                    style={{ userSelect: "none" }}
                  >
                    {lbl.title}
                  </text>
                  <text
                    x={lbl.x + lbl.width - 8}
                    y={lbl.y + lbl.height / 2 + 0.5}
                    textAnchor="end"
                    dominantBaseline="central"
                    fill={palette.labelMetric}
                    fontSize="10"
                    fontWeight="500"
                    style={{
                      userSelect: "none",
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {lbl.metric}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Top HUD Bar: Title & Live Summary (Left) + Country Filter & Legend (Right) */}
      <div className="pointer-events-none absolute left-3 right-3 top-3 z-[500] flex flex-wrap items-start justify-between gap-2">
        <div className="pointer-events-auto rounded-lg border border-border/90 bg-surface/92 px-3 py-2 shadow-sm backdrop-blur-md dark:border-white/10 dark:bg-[#0f172a]/85">
          <h2 className="text-xs font-semibold leading-tight text-foreground">
            {t("mapTitle")}
          </h2>
          <p className="mt-0.5 text-[10px] leading-tight text-foreground-muted tabular-nums">
            {validItems.length > 0
              ? t("mapSummary", {
                  hubs: hubs.length,
                  destinations: validItems.length,
                })
              : t("mapSubtitle")}
          </p>
        </div>

        <div className="pointer-events-auto flex flex-wrap items-center justify-end gap-2">
          {focusedCountryCode && (
            <div className="flex items-center gap-1.5 rounded-lg border border-accent/35 bg-surface/95 px-2.5 py-1.5 text-[11px] font-medium text-foreground shadow-sm backdrop-blur-md dark:bg-[#0f172a]/90">
              <CountryFlag code={focusedCountryCode} size="sm" />
              <span>{focusedCountryName || focusedCountryCode}</span>
              {onClearCountryFocus && (
                <button
                  type="button"
                  onClick={onClearCountryFocus}
                  aria-label={t("mapClearFilter")}
                  className="ml-0.5 inline-flex size-4 items-center justify-center rounded text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
                >
                  <X className="size-3" />
                </button>
              )}
            </div>
          )}

          <div className="flex items-center gap-3 rounded-lg border border-border/90 bg-surface/92 px-3 py-1.5 text-[11px] text-foreground-secondary shadow-sm backdrop-blur-md dark:border-white/10 dark:bg-[#0f172a]/85">
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2 rounded-full"
                style={{ backgroundColor: palette.download }}
              />
              {t("download")}
            </span>
            <span className="flex items-center gap-1.5">
              <i
                className="inline-block size-2 rounded-full"
                style={{ backgroundColor: palette.upload }}
              />
              {t("upload")}
            </span>
            {sourceCoordinates && (
              <span className="hidden items-center gap-1.5 sm:flex">
                <i
                  className="inline-block size-2.5 rounded-full border-2"
                  style={{
                    backgroundColor: palette.gateway,
                    borderColor: palette.gatewayBorder,
                    boxShadow: `0 0 0 1px ${palette.gateway}`,
                  }}
                />
                {t("mapGatewayLegend")}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Bottom-Left Gateway Origin Badge */}
      {sourceGatewayName && (
        <div className="pointer-events-none absolute bottom-3 left-3 z-[500]">
          <div className="flex items-center gap-2 rounded-lg border border-border/90 bg-surface/92 px-3 py-1.5 text-[11px] text-foreground shadow-sm backdrop-blur-md dark:border-white/10 dark:bg-[#0f172a]/85 dark:text-foreground-secondary">
            <span
              className={cn(
                "inline-block size-2 shrink-0 rounded-full",
                sourceCoordinates ? "bg-accent" : "bg-foreground-muted/60",
              )}
              aria-hidden="true"
            />
            <span>
              {sourceCoordinates
                ? t("sourceGateway", { name: sourceGatewayName })
                : t("sourceGatewayUnknown", { name: sourceGatewayName })}
            </span>
          </div>
        </div>
      )}

      {/* Bottom-Right Custom Map Controls (never overlaps top-left title or attribution) */}
      <div
        className="pointer-events-auto absolute bottom-8 right-3 z-[500] flex items-center gap-0.5 rounded-lg border border-border/90 bg-surface/92 p-1 shadow-sm backdrop-blur-md dark:border-white/10 dark:bg-[#0f172a]/85"
        role="toolbar"
        aria-label={t("mapControls")}
      >
        <button
          type="button"
          onClick={handleZoomIn}
          title={t("mapZoomIn")}
          aria-label={t("mapZoomIn")}
          className="inline-flex size-7 items-center justify-center rounded-md text-foreground-secondary transition-colors hover:bg-surface-hover hover:text-foreground"
        >
          <Plus className="size-3.5" />
        </button>
        <button
          type="button"
          onClick={handleZoomOut}
          title={t("mapZoomOut")}
          aria-label={t("mapZoomOut")}
          className="inline-flex size-7 items-center justify-center rounded-md text-foreground-secondary transition-colors hover:bg-surface-hover hover:text-foreground"
        >
          <Minus className="size-3.5" />
        </button>
        <div className="mx-0.5 h-4 w-px bg-border" />
        <button
          type="button"
          onClick={handleResetView}
          title={t("mapFitView")}
          aria-label={t("mapFitView")}
          className="inline-flex size-7 items-center justify-center rounded-md text-foreground-secondary transition-colors hover:bg-surface-hover hover:text-foreground"
        >
          <Maximize2 className="size-3.5" />
        </button>
        {sourceCoordinates && (
          <button
            type="button"
            onClick={() => setMotionPaused((prev) => !prev)}
            title={motionPaused ? t("mapResumeMotion") : t("mapPauseMotion")}
            aria-label={
              motionPaused ? t("mapResumeMotion") : t("mapPauseMotion")
            }
            aria-pressed={motionPaused}
            className={cn(
              "inline-flex size-7 items-center justify-center rounded-md transition-colors hover:bg-surface-hover",
              motionPaused
                ? "bg-accent-soft text-accent"
                : "text-foreground-secondary hover:text-foreground",
            )}
          >
            {motionPaused ? (
              <Play className="size-3.5" />
            ) : (
              <Pause className="size-3.5" />
            )}
          </button>
        )}
      </div>

      {/* Floating Hub Inspector Drawer (opens on clicking a multi-endpoint hub) */}
      {selectedHub && (
        <aside
          data-testid="map-hub-inspector"
          className="pointer-events-auto absolute bottom-16 left-3 right-3 z-[550] flex max-h-[58%] flex-col overflow-hidden rounded-xl border border-border bg-surface/96 shadow-xl backdrop-blur-md sm:bottom-auto sm:left-auto sm:right-3 sm:top-16 sm:max-h-[calc(100%-144px)] sm:w-80 dark:border-white/12 dark:bg-[#0f172a]/94"
        >
          <div className="flex items-start justify-between gap-2 border-b border-border px-3.5 py-2.5 dark:border-white/10">
            <div className="flex min-w-0 items-center gap-2">
              {selectedHub.primaryCountryCode && (
                <CountryFlag code={selectedHub.primaryCountryCode} />
              )}
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold text-foreground">
                  {selectedHub.label}
                </div>
                <div className="mt-0.5 text-[10px] text-foreground-muted tabular-nums">
                  {t("mapHubMeta", {
                    destinations: selectedHub.items.length,
                    flows: formatPackets(selectedHub.flowCount),
                  })}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSelectedHubId(null)}
              aria-label={t("mapCloseInspector")}
              className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          </div>

          {/* Hub Aggregate Traffic Breakdown */}
          <div className="border-b border-border/80 bg-surface-subtle/60 px-3.5 py-2.5 dark:border-white/10 dark:bg-white/[0.02]">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-[11px] font-medium text-foreground-muted">
                {t("total")}
              </span>
              <span className="font-mono text-sm font-semibold text-foreground tabular-nums">
                {formatBytes(selectedHub.totalBytes)}
              </span>
            </div>
            <div className="mt-1.5 flex h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
              <div
                style={{
                  width: `${
                    selectedHub.totalBytes > 0
                      ? (selectedHub.downloadBytes / selectedHub.totalBytes) *
                        100
                      : 50
                  }%`,
                  backgroundColor: palette.download,
                }}
              />
              <div
                style={{
                  width: `${
                    selectedHub.totalBytes > 0
                      ? (selectedHub.uploadBytes / selectedHub.totalBytes) * 100
                      : 50
                  }%`,
                  backgroundColor: palette.upload,
                }}
              />
            </div>
            <div className="mt-1.5 flex items-center justify-between text-[10px] tabular-nums">
              <span
                className="flex items-center gap-1 font-mono font-medium"
                style={{ color: palette.download }}
              >
                <ArrowDown className="size-3" />
                {formatBytes(selectedHub.downloadBytes)}
              </span>
              <span
                className="flex items-center gap-1 font-mono font-medium"
                style={{ color: palette.upload }}
              >
                <ArrowUp className="size-3" />
                {formatBytes(selectedHub.uploadBytes)}
              </span>
            </div>

            {selectedHub.hasMultipleLocations && viewport.zoom < 9 && (
              <button
                type="button"
                onClick={() => handleZoomIntoHub(selectedHub)}
                className="mt-2.5 inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-border bg-surface px-2.5 py-1.5 text-[11px] font-medium text-foreground transition-colors hover:border-accent/40 hover:bg-surface-hover"
              >
                <ZoomIn className="size-3.5 text-accent" />
                <span>{t("mapZoomHub")}</span>
              </button>
            )}
          </div>

          {/* Ranked Endpoints inside this Hub */}
          <div className="flex-1 overflow-y-auto divide-y divide-border/60 dark:divide-white/5">
            {selectedHub.items.map((item) => {
              const itemTotal = item.download_bytes + item.upload_bytes;
              const maxItem = Math.max(
                selectedHub.items[0].download_bytes +
                  selectedHub.items[0].upload_bytes,
                1,
              );
              const sharePct = Math.max(3, (itemTotal / maxItem) * 100);
              const title = itemDisplayName(item);
              const secondary =
                item.domain && item.domain !== title
                  ? `${item.domain} · ${item.remote_ip}`
                  : item.city && item.city !== title
                    ? `${item.city} · ${item.remote_ip}`
                    : item.remote_ip;

              return (
                <button
                  key={item.remote_ip}
                  type="button"
                  onClick={() => onSelectDestination?.(item.remote_ip)}
                  className="group flex w-full flex-col gap-1 px-3.5 py-2 text-left transition-colors hover:bg-surface-hover/80"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <CountryFlag code={item.country_code} size="sm" />
                      <span className="truncate text-xs font-medium text-foreground group-hover:text-accent">
                        {title}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <span className="font-mono text-[11px] font-semibold text-foreground tabular-nums">
                        {formatBytes(itemTotal)}
                      </span>
                      <ChevronRight className="size-3.5 text-foreground-muted transition-transform group-hover:translate-x-0.5 group-hover:text-accent" />
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[10px] text-foreground-muted">
                    <span className="truncate font-mono">{secondary}</span>
                    <span className="shrink-0 tabular-nums">
                      {formatPackets(item.flow_count)} {t("columns.flows")}
                    </span>
                  </div>
                  <div className="mt-0.5 h-1 w-full overflow-hidden rounded-full bg-surface-subtle">
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${sharePct}%`,
                        backgroundColor:
                          item.upload_bytes > item.download_bytes * 1.15
                            ? palette.upload
                            : palette.download,
                      }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </aside>
      )}

      {/* Hover Tooltip Card (Smart non-clipping position) */}
      {hoveredHub && tooltipPos && (
        <div
          className="pointer-events-none absolute z-[700] w-62 rounded-xl border border-border bg-surface/96 p-3 shadow-xl backdrop-blur-md dark:border-white/15 dark:bg-[#0b1322]/96"
          style={{ left: `${tooltipPos.left}px`, top: `${tooltipPos.top}px` }}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-1.5 text-xs font-semibold text-foreground">
              {hoveredHub.primaryCountryCode && (
                <CountryFlag code={hoveredHub.primaryCountryCode} size="sm" />
              )}
              <span className="truncate">{hoveredHub.label}</span>
            </div>
            {hoveredHub.items.length > 1 && (
              <span className="shrink-0 rounded-full bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold text-accent tabular-nums">
                {hoveredHub.items.length}
              </span>
            )}
          </div>

          {hoveredHub.items.length === 1 && (
            <div className="mt-0.5 truncate font-mono text-[10px] text-foreground-muted">
              {hoveredHub.items[0].domain
                ? `${hoveredHub.items[0].domain} (${hoveredHub.items[0].remote_ip})`
                : hoveredHub.items[0].remote_ip}
            </div>
          )}

          <div className="mt-2 space-y-1 text-[11px]">
            <div className="flex justify-between gap-4 text-foreground-muted">
              <span>{t("total")}</span>
              <b className="font-mono text-foreground tabular-nums">
                {formatBytes(hoveredHub.totalBytes)}
              </b>
            </div>
            <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle">
              <div
                style={{
                  width: `${
                    hoveredHub.totalBytes > 0
                      ? (hoveredHub.downloadBytes / hoveredHub.totalBytes) * 100
                      : 50
                  }%`,
                  backgroundColor: palette.download,
                }}
              />
              <div
                style={{
                  width: `${
                    hoveredHub.totalBytes > 0
                      ? (hoveredHub.uploadBytes / hoveredHub.totalBytes) * 100
                      : 50
                  }%`,
                  backgroundColor: palette.upload,
                }}
              />
            </div>
            <div className="flex items-center justify-between text-[10px] tabular-nums">
              <span
                className="font-mono font-medium"
                style={{ color: palette.download }}
              >
                ↓ {formatBytes(hoveredHub.downloadBytes)}
              </span>
              <span
                className="font-mono font-medium"
                style={{ color: palette.upload }}
              >
                ↑ {formatBytes(hoveredHub.uploadBytes)}
              </span>
            </div>

            {hoveredHub.items.length > 1 ? (
              <div className="mt-2 space-y-1 border-t border-border/80 pt-1.5 dark:border-white/10">
                {hoveredHub.items.slice(0, 3).map((item) => (
                  <div
                    key={item.remote_ip}
                    className="flex items-center justify-between gap-2 text-[10px]"
                  >
                    <span className="truncate text-foreground-secondary">
                      {itemDisplayName(item)}
                    </span>
                    <span className="shrink-0 font-mono text-foreground tabular-nums">
                      {formatBytes(item.download_bytes + item.upload_bytes)}
                    </span>
                  </div>
                ))}
                <div className="pt-0.5 text-[10px] font-medium text-accent">
                  {t("mapClickClusterHint", { count: hoveredHub.items.length })}
                </div>
              </div>
            ) : (
              <div className="mt-1.5 flex items-center justify-between border-t border-border/80 pt-1.5 text-[10px] text-foreground-muted dark:border-white/10">
                <span>
                  {hoveredHub.primaryCountryName ||
                    hoveredHub.primaryCountryCode ||
                    tStatus("unknown")}
                </span>
                <span className="font-mono text-foreground-secondary tabular-nums">
                  {formatPackets(hoveredHub.items[0].flow_count)} /{" "}
                  {formatPackets(hoveredHub.items[0].client_count)}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {loading && (
        <div className="absolute inset-0 z-[600] flex items-center justify-center bg-surface/50 backdrop-blur-sm dark:bg-[#0b1220]/60">
          <Loader2 className="size-6 animate-spin text-primary" />
        </div>
      )}

      {!loading && validItems.length === 0 && (
        <div className="pointer-events-none absolute inset-0 z-[500] flex items-center justify-center p-4">
          <div className="pointer-events-auto rounded-xl border border-border bg-surface/95 px-6 py-4 text-center shadow-lg backdrop-blur-md dark:border-white/10 dark:bg-[#0f172a]/92">
            <div className="text-xs font-semibold text-foreground">
              {t("noGeoPoints")}
            </div>
            <div className="mt-1 text-[11px] text-foreground-muted">
              {t("noGeoPointsDesc")}
            </div>
            {focusedCountryCode && onClearCountryFocus && (
              <button
                type="button"
                onClick={onClearCountryFocus}
                className="mt-3 inline-flex items-center gap-1 rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-foreground transition-colors hover:bg-surface-hover"
              >
                <X className="size-3" />
                <span>{t("mapClearFilter")}</span>
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
