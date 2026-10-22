"""ARGUS Reporting Service (Phase 12). Generates PDF reports over
arbitrary time windows, combining the persistent event log (narrative)
with Prometheus range queries (numeric graphs)."""

import sqlite3
import time
import io
from pathlib import Path
from datetime import datetime, timedelta, timezone

import httpx
import yaml
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

from fastapi import FastAPI, Query
from fastapi.responses import Response, HTMLResponse
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="ARGUS Reporting Service")
app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent / "static"), name="static")

# Matches event_log.py in decision/app/ - that file resolves this path
# relative to itself (decision/app/../ == decision/), so this service
# must point at the exact same location, not Path.home() (which was
# the original bug - it was one directory short).
DB_PATH = Path(__file__).resolve().parent.parent / "decision" / "argus_events.db"
CLASSIFICATION_PATH = Path.home() / "argus" / "data-layer" / "classification.yaml"
PROM_URL = "http://localhost:9091"


def _load_asset_ids() -> list[str]:
    with open(CLASSIFICATION_PATH) as f:
        data = yaml.safe_load(f)
    return list(data["assets"].keys())


def _query_events(start_ts: float, end_ts: float) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM events WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp ASC",
        (start_ts, end_ts)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _prom_range(query: str, start_ts: float, end_ts: float, step: str) -> dict:
    try:
        resp = httpx.get(f"{PROM_URL}/api/v1/query_range", params={
            "query": query, "start": start_ts, "end": end_ts, "step": step
        }, timeout=10)
        return resp.json().get("data", {}).get("result", [])
    except Exception as e:
        print(f"[report] Prometheus query failed: {e}")
        return []


def _step_for_window(start_ts: float, end_ts: float) -> str:
    duration = end_ts - start_ts
    if duration <= 3600 * 3:
        return "15s"
    if duration <= 86400 * 2:
        return "2m"
    if duration <= 86400 * 31:
        return "1h"
    return "1d"


def _make_chart(title: str, series: list[dict], ylabel: str) -> io.BytesIO:
    fig, ax = plt.subplots(figsize=(6.5, 3))
    if not series:
        ax.text(0.5, 0.5, "No data for this window", ha="center", va="center")
    for s in series:
        label = s["metric"].get("asset_id", "unknown")
        times = [datetime.fromtimestamp(float(v[0]), tz=timezone.utc) for v in s["values"]]
        values = [float(v[1]) for v in s["values"]]
        ax.plot(times, values, label=label)
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    ax.legend(fontsize=7, loc="upper left")
    fig.autofmt_xdate()
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=120)
    plt.close(fig)
    buf.seek(0)
    return buf


def _build_pdf(window_label: str, start_ts: float, end_ts: float) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter,
                             topMargin=0.6 * inch, bottomMargin=0.6 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleBig", parent=styles["Title"], fontSize=20)
    story = []

    start_str = datetime.fromtimestamp(start_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    end_str = datetime.fromtimestamp(end_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    story.append(Paragraph("ARGUS Security Report", title_style))
    story.append(Paragraph(f"Window: {window_label}", styles["Heading2"]))
    story.append(Paragraph(f"{start_str} &nbsp;&mdash;&nbsp; {end_str}", styles["Normal"]))
    story.append(Paragraph(f"Generated: {datetime.now(tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
    story.append(Spacer(1, 0.3 * inch))

    events = _query_events(start_ts, end_ts)

    counts = {}
    for e in events:
        counts[e["event_type"]] = counts.get(e["event_type"], 0) + 1

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary_rows = [["Metric", "Count"]]
    summary_rows.append(["Enforcement actions", counts.get("enforcement", 0)])
    summary_rows.append(["Confirmed Attack (AI verdicts)",
                          sum(1 for e in events if e["event_type"] == "agent_verdict" and "Confirmed Attack" in e["summary"])])
    summary_rows.append(["Verification failures (recovery held)", counts.get("verification_failed", 0)])
    summary_rows.append(["Forensic captures", counts.get("forensic_capture", 0)])
    summary_rows.append(["HITL approvals requested", counts.get("hitl_requested", 0)])
    summary_rows.append(["Physical intrusions detected", counts.get("physical_intrusion", 0)])
    t = Table(summary_rows, colWidths=[3.5 * inch, 2 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.3 * inch))

    step = _step_for_window(start_ts, end_ts)
    story.append(Paragraph("Threat Index Over Time (per asset)", styles["Heading2"]))
    ti = _prom_range("argus_threat_index", start_ts, end_ts, step)
    story.append(Image(_make_chart("Threat Index", ti, "Score"), width=6.5 * inch, height=3 * inch))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Containment Posture Level Over Time (per asset)", styles["Heading2"]))
    cpl_series = _prom_range("argus_cpl", start_ts, end_ts, step)
    story.append(Image(_make_chart("CPL", cpl_series, "CPL (1=severe, 5=normal)"), width=6.5 * inch, height=3 * inch))
    story.append(PageBreak())

    story.append(Paragraph("Detailed Event Timeline", styles["Heading2"]))
    if not events:
        story.append(Paragraph("No events recorded in this window.", styles["Normal"]))
    else:
        rows = [["Time (UTC)", "Type", "Asset", "CPL", "Summary"]]
        for e in events:
            t_str = datetime.fromtimestamp(e["timestamp"], tz=timezone.utc).strftime("%H:%M:%S")
            rows.append([t_str, e["event_type"], e["asset_id"] or "-",
                         str(e["cpl"]) if e["cpl"] is not None else "-",
                         Paragraph(e["summary"], styles["Normal"])])
        tbl = Table(rows, colWidths=[0.7 * inch, 1.1 * inch, 1 * inch, 0.4 * inch, 3.3 * inch], repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(tbl)

    doc.build(story)
    return buf.getvalue()


def _window_bounds(kind: str, ref: str) -> tuple[float, float, str]:
    if kind == "hourly":
        start = datetime.fromisoformat(ref).replace(tzinfo=timezone.utc)
        end = start + timedelta(hours=1)
        label = f"Hourly report - {start.strftime('%Y-%m-%d %H:00')}"
    elif kind == "daily":
        start = datetime.fromisoformat(ref).replace(tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        label = f"Daily report - {start.strftime('%Y-%m-%d')}"
    elif kind == "weekly":
        start = datetime.fromisoformat(ref).replace(tzinfo=timezone.utc)
        end = start + timedelta(days=7)
        label = f"Weekly report - {start.strftime('%Y-%m-%d')} to {end.strftime('%Y-%m-%d')}"
    elif kind == "monthly":
        parts = ref.split(":")
        start = datetime.strptime(parts[0], "%Y-%m").replace(tzinfo=timezone.utc)
        if len(parts) == 2:
            end_month = datetime.strptime(parts[1], "%Y-%m").replace(tzinfo=timezone.utc)
            end = (end_month.replace(day=28) + timedelta(days=4)).replace(day=1)
        else:
            end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
        label = f"Monthly report - {start.strftime('%Y-%m')} to {end.strftime('%Y-%m')}"
    elif kind == "yearly":
        start = datetime.strptime(ref, "%Y").replace(tzinfo=timezone.utc)
        end = start.replace(year=start.year + 1)
        label = f"Yearly report - {start.strftime('%Y')}"
    else:
        raise ValueError(f"unknown report kind: {kind}")
    return start.timestamp(), end.timestamp(), label


@app.get("/report")
def get_report(kind: str = Query(..., pattern="^(hourly|daily|weekly|monthly|yearly)$"),
                ref: str = Query(...)):
    start_ts, end_ts, label = _window_bounds(kind, ref)
    pdf_bytes = _build_pdf(label, start_ts, end_ts)
    filename = f"argus_{kind}_report_{ref.replace(':', '_')}.pdf"
    return Response(
        content=pdf_bytes, media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.get("/", response_class=HTMLResponse)
def form():
    return """
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <title>ARGUS Security Reporting</title>
      <link rel="icon" href="/static/logo.png">
      <style>
        :root {
          --argus-orange: #f2a541;
          --argus-pink: #d6136c;
          --bg: #0f1117;
          --card: #171a23;
          --border: #2a2e3a;
          --text: #e6e7eb;
          --text-dim: #8b8f9c;
        }
        * { box-sizing: border-box; }
        body {
          margin: 0;
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
          background: var(--bg);
          font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
          color: var(--text);
        }
        .card {
          background: var(--card);
          border: 1px solid var(--border);
          border-radius: 14px;
          padding: 36px 40px 32px;
          width: 420px;
          box-shadow: 0 20px 60px rgba(0,0,0,0.4);
        }
        .logo-wrap { text-align: center; margin-bottom: 8px; }
        .logo-wrap img { width: 72px; height: 72px; object-fit: contain; }
        h1 {
          text-align: center;
          font-size: 20px;
          margin: 4px 0 2px;
          background: linear-gradient(90deg, var(--argus-orange), var(--argus-pink));
          -webkit-background-clip: text;
          background-clip: text;
          color: transparent;
        }
        .subtitle {
          text-align: center;
          color: var(--text-dim);
          font-size: 13px;
          margin-bottom: 28px;
        }
        label {
          display: block;
          font-size: 12px;
          text-transform: uppercase;
          letter-spacing: 0.04em;
          color: var(--text-dim);
          margin: 16px 0 6px;
        }
        select, input[type=text] {
          width: 100%;
          padding: 11px 12px;
          background: #0f1117;
          border: 1px solid var(--border);
          border-radius: 8px;
          color: var(--text);
          font-size: 14px;
          outline: none;
        }
        select:focus, input[type=text]:focus {
          border-color: var(--argus-pink);
        }
        .hint { font-size: 11px; color: var(--text-dim); margin-top: 6px; }
        button {
          width: 100%;
          margin-top: 26px;
          padding: 13px;
          border: none;
          border-radius: 8px;
          font-size: 14px;
          font-weight: 600;
          color: #fff;
          cursor: pointer;
          background: linear-gradient(90deg, var(--argus-orange), var(--argus-pink));
          transition: transform 0.12s ease, box-shadow 0.12s ease;
        }
        button:hover {
          transform: translateY(-1px);
          box-shadow: 0 8px 20px rgba(214, 19, 108, 0.35);
        }
        .footer {
          text-align: center;
          font-size: 11px;
          color: var(--text-dim);
          margin-top: 22px;
        }
      </style>
    </head>
    <body>
      <div class="card">
        <div class="logo-wrap"><img src="/static/logo.png" alt="ARGUS"></div>
        <h1>ARGUS Security Reporting</h1>
        <div class="subtitle">Generate an on-demand containment report</div>
        <form action="/report" method="get">
          <label>Report window</label>
          <select name="kind" onchange="updateHint(this.value)">
            <option value="hourly">Hourly</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
            <option value="yearly">Yearly</option>
          </select>

          <label id="refLabel">Reference</label>
          <input type="text" name="ref" id="refInput" placeholder="2026-09-14T09:00">
          <div class="hint" id="hintText">Format: YYYY-MM-DDTHH:MM</div>

          <button type="submit">Generate &amp; Download PDF</button>
        </form>
        <div class="footer">Project ARGUS &mdash; Adaptive Response &amp; Graduated Universal Segmentation</div>
      </div>
      <script>
        function updateHint(kind) {
          const examples = {
            hourly: "2026-09-14T09:00", daily: "2026-09-14", weekly: "2026-09-14",
            monthly: "2026-03 or 2026-03:2026-06", yearly: "2026"
          };
          document.getElementById("refInput").placeholder = examples[kind];
          document.getElementById("hintText").innerText = "Format: " + examples[kind];
        }
      </script>
    </body>
    </html>
    """
