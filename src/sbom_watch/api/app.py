"""FastAPI application with REST endpoints and minimal dashboard."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from sbom_watch.storage.db import get_session
from sbom_watch.storage.models import StoredDiff, StoredFinding, StoredSBOM

logger = logging.getLogger(__name__)

app = FastAPI(title="sbom-watch", version="0.1.0")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'"
        )
        return response


app.add_middleware(SecurityHeadersMiddleware)


@app.get("/api/sboms")
def list_sboms(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[dict[str, object]]:
    with get_session() as session:
        sboms = session.query(StoredSBOM).order_by(StoredSBOM.ingested_at.desc()).limit(limit).all()
        return [
            {
                "id": s.id,
                "project_name": s.project_name,
                "version": s.version,
                "component_count": s.component_count,
                "ingested_at": s.ingested_at.isoformat(),
            }
            for s in sboms
        ]


@app.get("/api/diffs")
def list_diffs(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[dict[str, object]]:
    with get_session() as session:
        diffs = session.query(StoredDiff).order_by(StoredDiff.created_at.desc()).limit(limit).all()
        return [
            {
                "id": d.id,
                "project_name": d.project_name,
                "old_version": d.old_version,
                "new_version": d.new_version,
                "aggregate_score": d.aggregate_score,
                "decision": d.decision,
                "created_at": d.created_at.isoformat(),
            }
            for d in diffs
        ]


@app.get("/api/findings")
def list_findings(
    diff_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    with get_session() as session:
        q = session.query(StoredFinding).order_by(StoredFinding.created_at.desc())
        if diff_id is not None:
            q = q.filter(StoredFinding.diff_id == diff_id)
        findings = q.limit(limit).all()
        return [
            {
                "id": f.id,
                "diff_id": f.diff_id,
                "severity": f.severity,
                "detector_type": f.detector_type,
                "component_name": f.component_name,
                "message": f.message,
                "score": f.score,
            }
            for f in findings
        ]


_DASHBOARD_JS = """\
fetch('/api/diffs').then(function(r) { return r.json(); }).then(function(diffs) {
  var container = document.getElementById('diffs');
  var h = document.createElement('h2');
  h.textContent = 'Recent Diffs';
  container.appendChild(h);
  var tbl = document.createElement('table');
  var hdr = document.createElement('tr');
  ['Project','Versions','Score','Decision','Date'].forEach(function(t) {
    var th = document.createElement('th');
    th.textContent = t;
    hdr.appendChild(th);
  });
  tbl.appendChild(hdr);
  diffs.forEach(function(d) {
    var tr = document.createElement('tr');
    var cells = [
      String(d.project_name),
      String(d.old_version) + ' to ' + String(d.new_version),
      Number(d.aggregate_score).toFixed(1),
      String(d.decision),
      new Date(d.created_at).toLocaleDateString()
    ];
    cells.forEach(function(cell, i) {
      var td = document.createElement('td');
      td.textContent = cell;
      if (i === 3) td.className = d.decision;
      tr.appendChild(td);
    });
    tbl.appendChild(tr);
  });
  container.appendChild(tbl);
});
"""

_DASHBOARD_CSS = """\
body { font-family: system-ui; max-width: 900px; margin: 2em auto; padding: 0 1em; }
table { width: 100%; border-collapse: collapse; margin: 1em 0; }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
th { background: #f5f5f5; }
.block { color: #d32f2f; }
.review { color: #f57c00; }
.warn { color: #fbc02d; }
.pass { color: #388e3c; }
"""

_FAVICON_SVG = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="6" fill="#134b70"/>
  <path d="M8 10h16v3H8zm0 6h11v3H8zm0 6h16v3H8z" fill="#fff"/>
</svg>
"""


@app.get("/assets/dashboard.js")
def dashboard_js() -> HTMLResponse:
    return HTMLResponse(
        content=_DASHBOARD_JS,
        media_type="text/javascript",
    )


@app.get("/assets/dashboard.css")
def dashboard_css() -> Response:
    return Response(content=_DASHBOARD_CSS, media_type="text/css")


@app.get("/assets/favicon.svg")
def favicon() -> Response:
    return Response(content=_FAVICON_SVG, media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> str:
    return """<!DOCTYPE html>
<html>
<head><title>sbom-watch</title>
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/dashboard.css"></head>
<body>
<h1>sbom-watch Dashboard</h1>
<p>API endpoints: <a href="/api/sboms">/api/sboms</a> |
<a href="/api/diffs">/api/diffs</a> |
<a href="/api/findings">/api/findings</a></p>
<div id="diffs"></div>
<script src="/assets/dashboard.js" defer></script>
</body></html>"""
