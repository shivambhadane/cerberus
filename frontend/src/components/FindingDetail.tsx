import { useEffect, useId, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { ApiError, getFinding, updateFindingStatus } from "../api";
import { formatDate, fixed1, percent } from "../lib/format";
import { toHash } from "../lib/router";
import type { Criticality, FindingDetail as Detail } from "../types";
import { CriticalityEditor } from "./CriticalityEditor";
import { Banner, DetectionBadge, ErrorBanner, ExploitBadge, RiskScore, SkeletonRows, StatusBadge } from "./ui";

const STATUSES = [
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "resolved", label: "Resolved" },
  { value: "false_positive", label: "False positive" },
];

export function FindingDetail({
  findingId,
  onClose,
  onChanged,
}: {
  findingId: string;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  const statusId = useId();

  useEffect(() => {
    const controller = new AbortController();
    setDetail(null);
    setError(null);
    setNotice("");
    getFinding(findingId, controller.signal)
      .then(setDetail)
      .catch((e: ApiError) => e.name !== "AbortError" && setError(e));
    return () => controller.abort();
  }, [findingId]);

  // Move focus into the panel once it has content, so a keyboard user lands on it.
  useEffect(() => {
    if (detail) heading.current?.focus();
  }, [detail?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  async function changeStatus(status: string) {
    setSaving(true);
    try {
      setDetail(await updateFindingStatus(findingId, status));
      setNotice(`Status set to ${status.replace("_", " ")}.`);
      onChanged();
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setSaving(false);
    }
  }

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") onClose();
  };

  const explanation = detail?.explanation;

  return (
    <aside className="panel detail" id="finding-detail" aria-label="Finding detail" onKeyDown={onKeyDown}>
      {error && <ErrorBanner error={error} />}
      {!detail && !error && <SkeletonRows rows={6} />}
      {detail && explanation && (
        <div className="stack">
          <div className="cluster" style={{ justifyContent: "space-between" }}>
            {/* The plain-language headline, not the CVE id, is what a developer sees first. */}
            <h2 ref={heading} tabIndex={-1}>{explanation.what_we_found}</h2>
            <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>
              Close<span className="sr-only"> finding detail</span>
            </button>
          </div>
          <p className="muted mono">
            {detail.cve_id}
            {detail.domain && <> · {detail.domain}</>}
          </p>

          <div className="cluster">
            <RiskScore score={detail.risk_score} />
            <ExploitBadge tier={detail.exploitability.tier} />
            <DetectionBadge method={detail.detection_method} />
            <StatusBadge status={detail.status} />
          </div>

          <section aria-labelledby={`${statusId}-problem`}>
            <h3 id={`${statusId}-problem`} className="field-label">What is the problem?</h3>
            <p className="reasoning-text">{explanation.what_is_the_problem}</p>
          </section>

          <section aria-labelledby={`${statusId}-matters`}>
            <h3 id={`${statusId}-matters`} className="field-label">Why does it matter?</h3>
            <p className="reasoning-text">{explanation.why_it_matters}</p>
          </section>

          {/* The question everyone asks next: is anyone actually using this? Four tiers from
              scoring/exploitability.py, built only from CISA KEV, EPSS and whether public
              exploit code is known. It describes exploitability and never supplies an exploit. */}
          <section aria-labelledby={`${statusId}-exploit`} className={`exploit-panel exploit-panel-${detail.exploitability.tier}`}>
            <h3 id={`${statusId}-exploit`} className="field-label">Can anyone actually exploit this?</h3>
            <p className="reasoning-text"><strong>{detail.exploitability.label}.</strong> {detail.exploitability.summary}</p>
            <dl className="stacked-facts">
              <dt>Evidence</dt>
              <dd>{detail.exploitability.evidence}</dd>
              <dt>What an attacker gains</dt>
              <dd>{detail.exploitability.impact}</dd>
              <dt>How urgent</dt>
              <dd>{detail.exploitability.urgency}</dd>
            </dl>
          </section>

          <section aria-labelledby={`${statusId}-detected`}>
            <h3 id={`${statusId}-detected`} className="field-label">How was it detected?</h3>
            <dl className="kv">
              <dt>Host</dt>
              <dd>{explanation.how_it_was_detected.host}:{explanation.how_it_was_detected.port}</dd>
              <dt>Technology</dt>
              <dd>{explanation.how_it_was_detected.technology ?? "Not identified"}</dd>
              <dt>Detection</dt>
              <dd><DetectionBadge method={explanation.how_it_was_detected.detection_method} /></dd>
              <dt>Found by</dt>
              <dd>{explanation.how_it_was_detected.detected_by_tool ?? "version match"}</dd>
              <dt>Detected</dt>
              <dd>{formatDate(detail.detected_at)}</dd>
            </dl>
          </section>

          <section aria-labelledby={`${statusId}-serious`}>
            <h3 id={`${statusId}-serious`} className="field-label">How serious is it?</h3>
            <dl className="kv">
              <dt>Cerberus risk</dt>
              <dd>{fixed1(explanation.how_serious.risk_score)}</dd>
              <dt>CVSS</dt>
              <dd>{fixed1(explanation.how_serious.cvss_score)}</dd>
              <dt>EPSS</dt>
              <dd>{percent(explanation.how_serious.epss_score)}</dd>
              <dt>KEV</dt>
              <dd>{explanation.how_serious.kev_listed ? `Listed${detail.kev_date_added ? ` (${detail.kev_date_added})` : ""}` : "Not listed"}</dd>
              <dt>Asset criticality</dt>
              <dd>{explanation.how_serious.asset_criticality ?? "Not set"}</dd>
            </dl>
          </section>

          {explanation.why_this_priority && (
            <section aria-labelledby={`${statusId}-priority`}>
              <h3 id={`${statusId}-priority`} className="field-label">Why this priority?</h3>
              <p className="reasoning-text">{explanation.why_this_priority}</p>
            </section>
          )}

          <section aria-labelledby={`${statusId}-crit`}>
            <h3 id={`${statusId}-crit`} className="field-label" style={{ marginBottom: "var(--space-2)" }}>Asset criticality</h3>
            <CriticalityEditor
              asset={{
                id: detail.asset.id,
                hostname: detail.asset.hostname,
                port: detail.asset.port,
                criticality: (detail.asset_criticality as Criticality | null) ?? null,
                criticality_reason: detail.asset_criticality_reason,
                criticality_source: detail.asset_criticality_source,
              }}
              onSaved={() => {
                setNotice("Criticality saved. This asset's findings have been re-ranked.");
                onChanged();
                getFinding(findingId).then(setDetail).catch(() => undefined);
              }}
            />
          </section>

          <section aria-labelledby={`${statusId}-fix`}>
            <h3 id={`${statusId}-fix`} className="field-label">What should I do?</h3>
            <p className="reasoning-text">{explanation.what_to_do}</p>
          </section>

          <section aria-labelledby={`${statusId}-verify`}>
            <h3 id={`${statusId}-verify`} className="field-label">How do I verify the fix?</h3>
            <p className="reasoning-text">{explanation.how_to_verify}</p>
          </section>

          {detail.evidence && (
            <p className="reasoning-text">
              <strong>Raw evidence. </strong>
              {detail.evidence}
            </p>
          )}

          <div className="field">
            <label className="field-label" htmlFor={statusId}>Finding status</label>
            <select id={statusId} className="select" value={detail.status} disabled={saving} onChange={(e) => void changeStatus(e.target.value)}>
              {STATUSES.map((s) => (
                <option key={s.value} value={s.value}>{s.label}</option>
              ))}
            </select>
          </div>

          <div role="status" aria-live="polite">
            {notice && <Banner tone="success">{notice}</Banner>}
          </div>

          <div className="detail-actions">
            <a className="btn btn-secondary btn-sm" href={toHash("evidence", { target: `${detail.asset.hostname}:${detail.asset.port}` })}>
              View evidence for this asset
            </a>
          </div>
        </div>
      )}
    </aside>
  );
}
