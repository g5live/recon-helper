"""Turn recorded scan differences into a short retest note."""

from recon.compare import EndpointDelta, declared_port_scope, scope_warnings
from recon.evidence import SavedScan

def render_retest_summary(
    baseline: SavedScan,
    retest: SavedScan,
    deltas: tuple[EndpointDelta, ...],
    *,
    baseline_name: str | None = None,
    retest_name: str | None = None,
    review: bool = False,
) -> str:
    baseline_label = f"`{baseline_name}` ({baseline.source})" if baseline_name else baseline.source
    retest_label = f"`{retest_name}` ({retest.source})" if retest_name else retest.source
    lines = [
        "# Retest review" if review else "# Retest summary",
        "",
        f"- Baseline: {baseline_label} ({baseline.started_at or 'time not recorded'})",
        f"- Retest: {retest_label} ({retest.started_at or 'time not recorded'})",
        "- Scan scope and network vantage point have not been independently verified.",]

    if baseline.interrupted is True or retest.interrupted is True:
        lines.append("- At least one scan was interrupted; its observations are partial.")
    lines.extend(("", "## Changes and gaps", ""))
    lines.extend(f"- {warning}" for warning in scope_warnings(baseline, retest))
    retest_port_scope = declared_port_scope(retest)
    entries = []

    for delta in deltas:
        address, protocol, port = delta.endpoint
        endpoint = f"`{address}` on `{port}/{protocol}`"
        before, after = delta.before, delta.after
        if before is None and after is not None:
            entries.append(
                f"- {endpoint}: recorded as `{after.outcome}` in the retest. "
                "No baseline observation is available.")
        elif after is None:
            reason = (
                "The port was outside the retest’s recorded port selection."
                if retest_port_scope and (protocol, port) not in retest_port_scope
                else "No retest observation was recorded.")
            entries.append(f"- {endpoint}: status not reassessed. {reason}")
        elif before.outcome != after.outcome:
            entries.append(
                f"- {endpoint}: the baseline recorded `{before.outcome}`; "
                f"the retest recorded `{after.outcome}`.")
        if after is not None and "certificate fingerprint changed" in delta.tls_changes:
            verified = (after.tls or {}).get("certificate_verified") is True
            detail = " The retest certificate verified successfully." if verified else ""
            entries.append(f"- {endpoint}: the TLS certificate changed.{detail}")
        if "verification result changed" in delta.tls_changes:
            entries.append(f"- {endpoint}: the TLS verification result changed.")

    if review and entries:
        for entry in entries:
            lines.append(f"- [ ] {entry.removeprefix('- ')}")
            lines.append("  - Note:")
    else:
        lines.extend(entries or ["- No endpoint changes or missing observations were reported."])

    if review:
        service_evidence = []
        for delta in deltas:
            observation = delta.after
            if observation is None or not observation.service:
                continue
            method = {
                "table": "port-based hint",
                "probed": "probe evidence",
                "banner": "banner evidence",
            }.get(observation.service_method, "identification method not recorded")
            address, protocol, port = delta.endpoint
            product = observation.product or "product not recorded"
            version = observation.version or "version not recorded"
            service_evidence.append(
                f"- `{address}` on `{port}/{protocol}`: "
                f"{observation.service} ({method}), {product}, {version}.")
        if service_evidence:
            lines.extend(["", "## Retest service evidence", "", *service_evidence])
        lines.extend([
            "",
            "## Advisory triage",
            "",
            "- Advisory reference:",
            "- Endpoint and observed product/version:",
            "- Evidence source:",
            "- Why the advisory might apply:",
            "- Version or configuration still to confirm:",
            "- Next evidence to check:",])

    return "\n".join(lines)