"""PDF report rendered from the stored scan result (ReportLab)."""
from __future__ import annotations

import io
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import APP_NAME, APP_VERSION
from app.database.models import ScanRecord

SEV_COLORS = {"critical": "#b3261e", "high": "#d9480f", "medium": "#b7791f", "low": "#2b6cb0", "info": "#5f6b7a"}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
NAVY = colors.HexColor("#14213d")


def _t(value: Any, limit: int = 600) -> str:
    """Make arbitrary (possibly target-controlled) text safe for ReportLab Paragraphs."""
    text = "" if value is None else str(value)
    if len(text) > limit:
        text = text[:limit] + "..."
    text = text.encode("latin-1", "replace").decode("latin-1")
    return escape(text)


def _fmt_time(iso: str | None) -> str:
    if not iso:
        return "-"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return iso


def render_pdf_report(record: ScanRecord) -> bytes:
    if record.status != "completed" or record.result is None:
        raise ValueError("Only completed scans can be exported.")
    r = record.result
    sc = r["score"]
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, textColor=NAVY, alignment=TA_LEFT, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=5)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, spaceBefore=6, spaceAfter=2)
    mono = ParagraphStyle("mono", parent=small, fontName="Courier", fontSize=7.5, leading=9.5)

    def P(text, style=body):
        return Paragraph(_t(text, 1200), style)

    def table(rows, widths, header=True):
        data = [[Paragraph(_t(c, 400), small) if not isinstance(c, Paragraph) else c for c in row] for row in rows]
        t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9cfda")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf4"))]
        t.setStyle(TableStyle(style))
        return t

    story: list = []
    tgt = r["target"]
    story += [Paragraph(_t(APP_NAME), h1), P("Security assessment report"), Spacer(1, 6)]
    story.append(table([
        ["Target website", tgt["input_url"]],
        ["Host / resolved IPs", f"{tgt['host']} / {', '.join(tgt['resolved_ips'])}"],
        ["Scanned URL (final)", f"{tgt['scanned_url']}  ->  {tgt['final_url']}"],
        ["Scan started", _fmt_time(r["started_at"])],
        ["Scan duration", f"{r['duration_seconds']} s"],
        ["Scan ID", r["scan_id"]],
    ], [40 * mm, 130 * mm], header=False))

    story.append(Paragraph("Overall result", h2))
    story.append(table([
        ["Security score", f"{sc['score']} / 100"],
        ["Rating", sc["rating"]],
        ["Risk level", sc["risk_level"]],
        ["Total findings", f"{sc['total_findings']} (Critical {sc['severity_counts']['critical']}, High {sc['severity_counts']['high']}, "
                           f"Medium {sc['severity_counts']['medium']}, Low {sc['severity_counts']['low']}, Info {sc['severity_counts']['info']})"],
        ["Checks", f"Passed {sc['passed_checks']}, Failed {sc['failed_checks']}, Not tested {sc['not_tested_checks']}, Informational {sc['informational_checks']}"],
    ], [40 * mm, 130 * mm], header=False))
    story += [Spacer(1, 4), P(sc["disclaimer"], small)]

    # ---- findings by severity
    story.append(Paragraph("Findings by severity", h2))
    findings = r["findings"]
    if not findings:
        story.append(P("No findings were produced by the checks that were performed."))
    for sev in ("critical", "high", "medium", "low", "info"):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        story.append(Paragraph(f'<font color="{SEV_COLORS[sev]}">{SEV_LABEL[sev]}</font> ({len(group)})', h3))
        for f in group:
            block = [
                Paragraph(f"<b>{_t(f['title'])}</b>", body),
                Paragraph(f"<b>Details:</b> {_t(f['description'], 900)}", small),
                Paragraph(f"<b>Why it matters:</b> {_t(f['why_it_matters'], 700)}", small),
                Paragraph(f"<b>Recommendation:</b> {_t(f['remediation'], 700)}", small),
            ]
            if f.get("example"):
                block.append(Paragraph(_t(f["example"], 500).replace("\n", "<br/>"), mono))
            block.append(Spacer(1, 5))
            story.append(KeepTogether(block))

    # ---- headers
    hdr = r["modules"].get("headers", {})
    story.append(Paragraph("HTTP header analysis", h2))
    if hdr.get("data", {}).get("headers"):
        rows = [["Header", "Value returned", "Status", "Severity"]]
        for h in hdr["data"]["headers"]:
            rows.append([h["name"], h["value"] if h["value"] else "(not set)", h["status"], SEV_LABEL.get(h["severity"], h["severity"])])
        story.append(table(rows, [48 * mm, 68 * mm, 28 * mm, 26 * mm]))
    else:
        story.append(P(f"Not tested. {hdr.get('reason', '')}"))

    # ---- TLS
    tls = r["modules"].get("tls", {}).get("data", {})
    story.append(Paragraph("TLS certificate", h2))
    if tls.get("state") in (None, "not_tested"):
        story.append(P("Not tested. " + _t(r["modules"].get("tls", {}).get("reason", ""))))
    else:
        rows = [["Result", tls.get("state_label")], ["Protocol negotiated", tls.get("protocol") or "-"], ["Cipher", tls.get("cipher") or "-"],
                ["Subject", tls.get("subject") or "-"], ["Issuer", tls.get("issuer") or "-"], ["Valid from", tls.get("not_before") or "-"],
                ["Valid until", tls.get("not_after") or "-"], ["Days remaining", tls.get("days_remaining") if tls.get("days_remaining") is not None else "-"],
                ["Verification error", tls.get("verification_error") or "none"],
                ["Details source", tls.get("details_source") or "-"]]
        story.append(table(rows, [40 * mm, 130 * mm], header=False))
        story.append(P(tls.get("note", ""), small))

    # ---- paths
    paths = r["modules"].get("paths", {}).get("data", {})
    story.append(Paragraph("Exposed path checks", h2))
    if paths.get("entries"):
        rows = [["Path", "HTTP", "Outcome", "Content type", "Assessment"]]
        for e in paths["entries"]:
            rows.append([e["path"], e["status_code"] if e["status_code"] is not None else "-", e["outcome"], e["content_type"] or "-", e["assessment"]])
        story.append(table(rows, [34 * mm, 12 * mm, 24 * mm, 32 * mm, 68 * mm]))
        story.append(P(paths.get("note", ""), small))
    else:
        story.append(P("Not tested. " + _t(r["modules"].get("paths", {}).get("reason", ""))))

    # ---- cookies / redirects / disclosure / mixed
    cookies = r["modules"].get("cookies", {}).get("data", {}).get("cookies", [])
    story.append(Paragraph("Cookies (values are never stored)", h2))
    if cookies:
        rows = [["Name", "Secure", "HttpOnly", "SameSite", "Issues"]]
        for c in cookies:
            rows.append([c["name"], "yes" if c["secure"] else "no", "yes" if c["httponly"] else "no", c["samesite"] or "-", ", ".join(c["issues"]) or "-"])
        story.append(table(rows, [42 * mm, 18 * mm, 20 * mm, 22 * mm, 68 * mm]))
    else:
        story.append(P("No cookies were observed in the responses fetched during this scan."))

    red = r["modules"].get("redirects", {}).get("data", {})
    story.append(Paragraph("Redirect behaviour", h2))
    story.append(P(f"HTTP probe: {red.get('probe_url', '-')} - state: {red.get('state', 'not tested')}"))
    for hop in red.get("chain", []):
        story.append(P(f"{hop['status']}  {hop['from']} -> {hop['to']}", small))

    disc = r["modules"].get("disclosure", {}).get("data", {}).get("disclosed", [])
    story.append(Paragraph("Information disclosure", h2))
    story.append(P("; ".join(f"{d['header']}: {d['value']}" for d in disc) if disc else "No disclosing headers observed."))

    mixed = r["modules"].get("mixed_content", {})
    story.append(Paragraph("Mixed content", h2))
    if mixed.get("status") == "completed" and mixed.get("data", {}).get("counts"):
        c = mixed["data"]["counts"]
        story.append(P(f"Active: {c['active']}, passive: {c['passive']}, insecure forms: {c['forms']}."))
    else:
        story.append(P("Not tested. " + _t(mixed.get("reason", ""))))
    for lim in mixed.get("data", {}).get("limitations", []):
        story.append(P("- " + lim, small))

    # ---- methodology, limitations, ethics
    story.append(Paragraph("Scoring methodology", h2))
    for line in sc["methodology"]:
        story.append(P("- " + line, small))
    story.append(Paragraph("Scan limitations", h2))
    for line in r["limitations"]:
        story.append(P("- " + line, small))
    story.append(Paragraph("Ethical disclaimer", h2))
    story.append(P("This report was produced by a non-invasive scanner that must only be used against systems you own or are explicitly "
                   "authorised to test. The authors accept no responsibility for misuse. Findings are indicators that need human review; "
                   "an absent finding is not a guarantee of security."))

    buf = io.BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5f6b7a"))
        canvas.drawString(18 * mm, 10 * mm, f"{APP_NAME} {APP_VERSION} - {tgt['host']} - scan {r['scan_id'][:8]}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                            title=f"Security report - {tgt['host']}", author=APP_NAME)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
