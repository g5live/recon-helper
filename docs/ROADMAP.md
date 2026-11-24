# Recon Helper roadmap

Recon Helper helps a tester turn scan results into a clear next action or a retest note. Use Nmap for broad discovery. Import its results, then use Recon Helper for targeted follow-up on selected in-scope services, such as TLS identity or SMTP STARTTLS. Keep each check tied to the evidence it produced so a retest can explain what changed and what still needs checking. Prioritise features that deepen verification or shorten the path from observation to a defensible retest note.

## 1. Compare scans and report a retest

**Core workflow implemented and verified.**

- TCP reports distinguish open connections, refusals, timeouts and other errors. Partial reports preserve recorded outcomes and open findings.
- Recon Helper JSON and Nmap XML import into a common format that retains the original export, explicit port observations and available scan metadata. Nmap’s declared port selection is kept by protocol. Service names inferred from port numbers are distinguishable from probe results.
- The offline `compare` command shows port outcomes and recorded TLS changes. It flags unequal or unknown declared scope and preserves gaps in observations.
- `compare --summary` produces an editable Markdown note with the source filenames, scope warnings and the evidence behind recorded changes.

The offline acceptance test distinguished a changed certificate, a refused connection and a port outside the retest’s selection. A live Kali-to-Meta2 check verified the mixed-format workflow with SSH and HTTP on two selected TCP ports.

**Remaining work.** Improve capture and comparison of scan settings and network vantage point where available. Nmap requested target scope can still be unknown. Consider printable HTML or PDF when there is a need for those formats.

## 2. Triage leads and review evidence

**Local review implemented and exercised in the lab.**

- `compare --review` produces a Markdown checklist with note fields, retest service evidence and a manual advisory triage section. Review decisions are saved by editing the generated file.
- Service evidence distinguishes port hints, banner-based identifications and Nmap probe results. It shows recorded product and version fields, including for endpoints whose port state stayed the same.

**Next.** Show the captured banner alongside its service entry. The live Meta2 HTTP response is already in the saved JSON and can verify this change offline.

**Later.** Match observed product and version evidence to candidate advisories and explain the match, what remains uncertain, and what evidence to verify. Revisit carrying review decisions across runs after the local workflow has had more use.

## 3. Map the attack surface

Link observed names, IPs, ports, services and certificates. Show where each relationship came from, when it was last seen and what changed between runs. Keep discovered leads distinct from authorised scope. Start with imported data before adding discovery integrations.

## 4. Add a cloud vantage point

Only add a collector if testing from an external network solves a real problem. Keep the collector opt-in, tied to an authorised scope, and clearly label its results with the vantage point. Local comparison and reporting should still work offline.

## 5. Add optional LLM summaries

Use an LLM to suggest wording from reviewed, selected evidence. Keep comparison, finding status and report facts deterministic. Show what data would leave the machine and require review before sharing generated text.

See [release readiness](RELEASE_READINESS.md) for work needed to package and publish the existing tool.
