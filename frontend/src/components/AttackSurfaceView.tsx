import { useEffect, useMemo, useState } from "react";
import { ApiError, getSurface } from "../api";
import { toHash } from "../lib/router";
import type { Exploitability, SurfaceDomain, SurfaceHost, SurfaceMap, SurfaceService } from "../types";
import {
  Badge,
  EXPLOITABILITY,
  EmptyState,
  ErrorBanner,
  ExploitBadge,
  PageHeader,
  SkeletonRows,
} from "./ui";

/** Worst first. The order the bar is drawn in and the order a reader should care about. */
const TIERS: Exploitability[] = ["actively_exploited", "public_exploit", "probable", "theoretical"];

const CRIT_TONE: Record<string, "neutral" | "warning" | "danger"> = {
  low: "neutral", medium: "neutral", high: "warning", critical: "danger",
};

const VERIFICATION_LABEL: Record<string, string> = {
  dns_txt: "DNS record", testbed: "Test lab", lab: "Test lab",
  vercel: "Vercel", netlify: "Netlify", cloudflare: "Cloudflare Pages",
};

/** A proportional bar of the four tiers. Reads at a glance: how much of this domain's
 *  surface is genuinely under attack versus merely imperfect. */
function ExploitBar({ totals }: { totals: SurfaceDomain["totals"] }) {
  const counts = TIERS.map((t) => ({ tier: t, n: totals[t] }));
  const total = counts.reduce((sum, c) => sum + c.n, 0);
  if (total === 0) return <p className="field-hint">No findings on this domain.</p>;

  return (
    <div className="stack" style={{ gap: "var(--space-1)" }}>
      <div
        className="exploit-bar"
        role="img"
        aria-label={counts.filter((c) => c.n).map((c) => `${c.n} ${EXPLOITABILITY[c.tier].label}`).join(", ")}
      >
        {counts.filter((c) => c.n > 0).map((c) => (
          <span
            key={c.tier}
            className={`exploit-seg exploit-${c.tier}`}
            style={{ flexGrow: c.n }}
            title={`${c.n} ${EXPLOITABILITY[c.tier].label}`}
          />
        ))}
      </div>
      <div className="cluster gap-xs" aria-hidden="true">
        {counts.filter((c) => c.n > 0).map((c) => (
          <span key={c.tier} className="exploit-key">
            <span className={`exploit-dot exploit-${c.tier}`} />
            {c.n} {EXPLOITABILITY[c.tier].short}
          </span>
        ))}
      </div>
    </div>
  );
}

function ServiceRow({ service, domainId }: { service: SurfaceService; domainId: string | null }) {
  const findingsHref = toHash("findings", {
    ...(domainId ? { domain: domainId } : {}),
    asset: service.asset_id,
  });
  return (
    <li className="surface-service">
      <span className="surface-port mono">:{service.port}</span>
      <span className="surface-tech">
        {service.technology ? (
          <span className="mono">{service.technology}</span>
        ) : (
          <span className="muted">unidentified service</span>
        )}
        <span className="field-hint">
          {service.protocol}
          {service.discovered_by_tool ? ` · found by ${service.discovered_by_tool}` : ""}
        </span>
      </span>
      <span className="cluster gap-xs surface-service-meta">
        {service.criticality && (
          <Badge tone={CRIT_TONE[service.criticality] ?? "neutral"}>{service.criticality}</Badge>
        )}
        <ExploitBadge tier={service.worst_exploitability} short />
        {service.finding_count > 0 ? (
          <a className="btn btn-ghost btn-sm" href={findingsHref}>
            {service.finding_count} finding{service.finding_count === 1 ? "" : "s"}
          </a>
        ) : (
          <span className="field-hint">clean</span>
        )}
      </span>
    </li>
  );
}

function HostBlock({ host, domainId }: { host: SurfaceHost; domainId: string | null }) {
  return (
    <li className="surface-host">
      <div className="surface-host-head">
        <span className="surface-host-name">
          <strong className="mono">{host.hostname}</strong>
          <span className="field-hint">
            {host.ip_address ?? "no resolved IP"} · {host.services.length} open port
            {host.services.length === 1 ? "" : "s"}
          </span>
        </span>
        <ExploitBadge tier={host.worst_exploitability} short />
      </div>
      <ul className="plain-list" role="list" aria-label={`Open ports on ${host.hostname}`}>
        {host.services.map((s) => (
          <ServiceRow key={s.asset_id} service={s} domainId={domainId} />
        ))}
      </ul>
    </li>
  );
}

function DomainCard({ node }: { node: SurfaceDomain }) {
  const orphaned = node.id === null;
  const headingId = `surface-${node.id ?? "unattributed"}`;
  const method = node.verification_method
    ? (VERIFICATION_LABEL[node.verification_method] ?? node.verification_method)
    : null;

  return (
    <article className="panel stack" aria-labelledby={headingId}>
      <div className="provider-head">
        <div className="provider-title">
          <h2 id={headingId} className={orphaned ? undefined : "mono"}>
            {orphaned ? "Unattributed assets" : node.domain}
          </h2>
          <span className="field-hint">
            {orphaned
              ? "Discovered before this account had verified domains, so Cerberus cannot say which domain they belong to. It does not guess."
              : `Verified by ${method ?? "unknown method"} · ${node.totals.hosts} host${
                  node.totals.hosts === 1 ? "" : "s"
                } · ${node.totals.open_ports} open port${node.totals.open_ports === 1 ? "" : "s"}`}
          </span>
        </div>
        {!orphaned && node.totals.findings > 0 && (
          <a className="btn btn-secondary btn-sm" href={toHash("findings", { domain: node.id ?? "" })}>
            All {node.totals.findings} findings
          </a>
        )}
      </div>

      <ExploitBar totals={node.totals} />

      {node.tech_stack.length > 0 && (
        <div className="stack" style={{ gap: "var(--space-1)" }}>
          <h3 className="section-title">Technology in use</h3>
          <div className="cluster gap-xs">
            {node.tech_stack.map((t) => (
              <span key={t.name} className="tech-chip mono">
                {t.name}
                {t.count > 1 && <span className="tech-chip-count">×{t.count}</span>}
              </span>
            ))}
          </div>
        </div>
      )}

      {node.hosts.length === 0 ? (
        <p className="field-hint">Nothing discovered yet. Run a scan to map this domain.</p>
      ) : (
        <ul className="plain-list surface-hosts" role="list" aria-label={`Hosts on ${node.domain ?? "unattributed assets"}`}>
          {node.hosts.map((h) => (
            <HostBlock key={h.hostname} host={h} domainId={node.id} />
          ))}
        </ul>
      )}
    </article>
  );
}

export function AttackSurfaceView() {
  const [map, setMap] = useState<SurfaceMap | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setError(null);
    getSurface(controller.signal)
      .then(setMap)
      .catch((e: ApiError) => e.name !== "AbortError" && setError(e));
    return () => controller.abort();
  }, []);

  const grand = useMemo(() => {
    if (!map) return null;
    const nodes = [...map.domains, ...(map.unattributed ? [map.unattributed] : [])];
    return nodes.reduce(
      (acc, n) => ({
        hosts: acc.hosts + n.totals.hosts,
        ports: acc.ports + n.totals.open_ports,
        findings: acc.findings + n.totals.findings,
        exploited: acc.exploited + n.totals.actively_exploited,
      }),
      { hosts: 0, ports: 0, findings: 0, exploited: 0 },
    );
  }, [map]);

  return (
    <div className="stack">
      <PageHeader
        title="Attack Surface"
        description="Everything you own, grouped by the domain it belongs to - hosts, the ports open on each, the software identified, and how much of it is actually being exploited. Built from what previous scans recorded; opening this page probes nothing."
      />
      {error && <ErrorBanner error={error} />}
      {!map && !error && <SkeletonRows rows={6} />}

      {map && grand && (map.domains.length > 0 || map.unattributed) && (
        <dl className="facts" aria-label="Across every domain">
          <dt>Hosts</dt>
          <dd className="mono">{grand.hosts}</dd>
          <dt>Open ports</dt>
          <dd className="mono">{grand.ports}</dd>
          <dt>Findings</dt>
          <dd className="mono">{grand.findings}</dd>
          <dt>Actively exploited</dt>
          <dd className="mono">{grand.exploited}</dd>
        </dl>
      )}

      {map && map.domains.length === 0 && !map.unattributed && (
        <div className="panel">
          <EmptyState
            title="No verified targets yet"
            action={<a className="btn btn-primary" href={toHash("domains", {})}>Go to Targets</a>}
          >
            Verify a domain or a deployment first, then its hosts, open ports and findings will map out here.
          </EmptyState>
        </div>
      )}

      {map?.domains.map((d) => <DomainCard key={d.id} node={d} />)}
      {map?.unattributed && <DomainCard node={map.unattributed} />}
    </div>
  );
}
