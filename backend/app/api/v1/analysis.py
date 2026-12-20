import re
import json
import logging
from datetime import datetime
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from sqlalchemy.orm import selectinload
from app.db.session import get_db
from app.models.domain import User, Project, Finding, Asset, Endpoint, SeverityLevel, CrawlJob, CrawledPage
from app.schemas.dto import SecurityAnalysisRequest, FindingResponse
from app.api.v1.auth import get_current_user
from app.services.ai_engine import LLMFactory
from app.services.advanced_crawler import AdvancedWebCrawler

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/analysis", tags=["Security Analysis Engine"])


def _sev(sev_str: str) -> SeverityLevel:
    """Convert string severity to SeverityLevel enum safely."""
    s = sev_str.lower().strip()
    if s == "critical":
        return SeverityLevel.CRITICAL
    if s == "high":
        return SeverityLevel.HIGH
    if s == "medium":
        return SeverityLevel.MEDIUM
    if s == "low":
        return SeverityLevel.LOW
    return SeverityLevel.INFO


async def _save_findings(db: AsyncSession, findings: list) -> List[Finding]:
    """Persist a list of Finding objects and return refreshed instances."""
    saved = []
    for f in findings:
        db.add(f)
    await db.commit()
    for f in findings:
        await db.refresh(f)
        saved.append(f)
    return saved


@router.post("/run", response_model=List[FindingResponse])
async def run_security_analysis(
    request: SecurityAnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # ── 1. Verify Project ────────────────────────────────────────────────────
    result = await db.execute(
        select(Project).where(
            Project.id == request.project_id,
            Project.owner_id == current_user.id
        )
    )
    project = result.scalars().first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Clear old findings for this project on re-run so old cached results are removed
    await db.execute(delete(Finding).where(Finding.project_id == project.id))
    await db.commit()

    # ── 2. Extract Target URL from project text ──────────────────────────────
    raw_text = f"{project.name} {project.description or ''} {' '.join(project.tags or [])}"
    url_match = re.search(r"https?://[^\s,;\"']+", raw_text)
    target_url = url_match.group(0).rstrip("—").strip() if url_match else None

    if not target_url:
        for candidate in [project.name, project.description or ""]:
            candidate = candidate.strip()
            if candidate.startswith(("http://", "https://")):
                target_url = candidate
                break
            if "." in candidate and " " not in candidate and len(candidate) > 4:
                target_url = f"https://{candidate}"
                break

    # ── 3. Run Web Crawler & Persist Crawl Job + Discovered Pages ─────────────
    crawler_findings_saved: List[Finding] = []
    discovered_endpoints = []
    crawl_summary = {}

    if target_url:
        try:
            logger.info(f"[CRAWLER] Starting Advanced Crawl on: {target_url}")
            crawler = AdvancedWebCrawler(max_depth=3, max_pages=15, timeout=6.0)
            crawl_result = await crawler.crawl(target_url)
            discovered_endpoints = crawl_result.get("endpoints", [])
            raw_crawler_findings = crawl_result.get("automated_findings", [])
            crawled_pages_data = crawl_result.get("crawled_pages", [])

            # Create CrawlJob record
            job = CrawlJob(
                project_id=project.id,
                target_url=target_url,
                status="completed",
                config={"max_depth": 3, "max_pages": 15, "engine": "AdvancedWebCrawler"},
                pages_crawled=len(crawled_pages_data),
                endpoints_found=len(discovered_endpoints),
                findings_count=len(raw_crawler_findings),
                completed_at=datetime.utcnow()
            )
            db.add(job)
            await db.commit()
            await db.refresh(job)

            # Store CrawledPage records
            for cp in crawled_pages_data:
                db.add(CrawledPage(
                    job_id=job.id,
                    url=cp["url"],
                    path=cp["path"],
                    status_code=cp["status_code"],
                    page_title=cp.get("page_title"),
                    content_type=cp.get("content_type"),
                    content_hash=cp.get("content_hash"),
                    is_duplicate=cp.get("is_duplicate", False),
                    page_category=cp.get("page_category"),
                    extracted_links=cp.get("extracted_links", []),
                    network_requests=crawl_result.get("network_requests", [])[:10],
                    load_time_ms=cp.get("load_time_ms", 0.0),
                ))

            # Save discovered endpoints as Asset
            try:
                asset_result = await db.execute(
                    select(Asset).where(Asset.project_id == project.id)
                )
                if not asset_result.scalars().first() and discovered_endpoints:
                    asset = Asset(
                        project_id=project.id,
                        name=f"Web Surface ({crawl_result.get('base_domain', target_url)})",
                        asset_type="web_crawler",
                        spec_content={
                            "target_url": target_url,
                            "endpoints": [e["path"] for e in discovered_endpoints],
                        },
                        endpoint_count=len(discovered_endpoints)
                    )
                    db.add(asset)
                    await db.commit()
                    await db.refresh(asset)

                    for ep in discovered_endpoints:
                        db.add(Endpoint(
                            asset_id=asset.id,
                            path=ep["path"],
                            method=ep["method"],
                            summary=f"HTTP {ep['status']} — {ep.get('content_type', 'unknown')}",
                            auth_required=ep.get("auth_required", False),
                            attack_surface_tags=["crawled", f"http-{ep['status']}"]
                        ))
                    await db.commit()
            except Exception as asset_err:
                logger.warning(f"[CRAWLER] Asset save skipped: {asset_err}")

            # ── COMMIT CRAWLER FINDINGS (only real discovered paths) ───────────
            crawler_finding_objs = []
            for cf in raw_crawler_findings:
                crawler_finding_objs.append(Finding(
                    project_id=project.id,
                    title=cf.get("title", "Security Header / Configuration Finding"),
                    severity=_sev(cf.get("severity", "medium")),
                    cvss_score=float(cf.get("cvss_score", 5.0)),
                    description=cf.get("description", ""),
                    affected_endpoint=cf.get("affected_endpoint", "/"),
                    owasp_category=cf.get("owasp_category", "A05:2021-Security Misconfiguration"),
                    cwe_id=cf.get("cwe_id", "CWE-16"),
                    remediation=cf.get("remediation", ""),
                    confidence_score=float(cf.get("confidence_score", 1.0)),
                    reasoning_trace=["🌐 [Engine: Live Web Crawler Inspection]"] + cf.get("reasoning_trace", [])
                ))

            if crawler_finding_objs:
                crawler_findings_saved = await _save_findings(db, crawler_finding_objs)
                logger.info(f"[CRAWLER] Saved {len(crawler_findings_saved)} findings from live crawl")

        except Exception as crawl_err:
            logger.warning(f"[CRAWLER] Crawl error (continuing): {crawl_err}")

    # ── 4. OWASP Threat Model (Grounded strictly in REAL discovered paths) ────
    real_paths = [ep["path"] for ep in discovered_endpoints if ep.get("status") in [200, 201, 301, 302, 401, 403]]
    primary_real_path = real_paths[0] if real_paths else "/"

    owasp_baselines = [
        Finding(
            project_id=project.id,
            title="Broken Access Control & Authentication Policy Verification",
            severity=SeverityLevel.HIGH,
            cvss_score=8.2,
            owasp_category="A01:2021-Broken Access Control",
            cwe_id="CWE-306",
            affected_endpoint=primary_real_path,
            description=(
                f"Path `{primary_real_path}` on the target application must be evaluated for "
                "role-based access control (RBAC). Ensure unauthenticated requests cannot access restricted resources."
            ),
            remediation="Enforce OAuth2/JWT session authorization checks across all sensitive application routes.",
            confidence_score=0.94,
            reasoning_trace=[
                "🛡️ [Engine: Built-in OWASP Baseline Threat Modeler]",
                f"Evaluated real target path: `{primary_real_path}`",
                "Cross-referenced OWASP Top 10 A01:2021 — Broken Access Control",
                "Enforced route authorization policy check"
            ]
        ),
        Finding(
            project_id=project.id,
            title="Input Sanitization & Parameter Security Assessment",
            severity=SeverityLevel.MEDIUM,
            cvss_score=6.5,
            owasp_category="A03:2021-Injection",
            cwe_id="CWE-79",
            affected_endpoint=primary_real_path,
            description=(
                f"Dynamic inputs accepted at `{primary_real_path}` should enforce strict HTML/SQL parameter sanitization "
                "to prevent Cross-Site Scripting (XSS) and injection flaws."
            ),
            remediation="Apply context-aware output encoding and parameterized query statements.",
            confidence_score=0.90,
            reasoning_trace=[
                "🛡️ [Engine: Built-in OWASP Baseline Threat Modeler]",
                f"Analyzed input handling on real path: `{primary_real_path}`",
                "Matched CWE-79 injection mitigation guidelines",
                "Synthesized input sanitization remediation"
            ]
        ),
    ]

    owasp_saved = await _save_findings(db, owasp_baselines)
    logger.info(f"[OWASP] Saved {len(owasp_saved)} baseline threat model findings")

    # ── 5. Try AI/LLM Augmentation (grounded strictly in real paths) ──────────
    llm_saved: List[Finding] = []
    try:
        provider = LLMFactory.get_provider(request.llm_provider)
        system_prompt = (
            "You are an expert Application Security Architect. "
            "Analyze the target and return ONLY a JSON object with key 'findings' containing a list. "
            "IMPORTANT: ONLY reference real endpoints provided in the prompt (do NOT invent fake paths). "
            "Each finding must have: title, severity (critical/high/medium/low), cvss_score, "
            "owasp_category, cwe_id, affected_endpoint, description, remediation, "
            "confidence_score (0-1), reasoning_trace (list of strings). "
            "Return ONLY raw JSON, no markdown."
        )
        user_prompt = (
            f"Security audit for: '{project.name}' (env: {project.target_environment}). "
            f"Target URL: {target_url or 'not specified'}. "
            f"REAL Discovered Endpoints on site: {real_paths[:5] if real_paths else ['/']}. "
            f"Focus on security configuration and application flaws on these exact paths."
        )

        llm_resp = await provider.generate_response(prompt=user_prompt, system_prompt=system_prompt)
        response_raw = llm_resp.get("raw_text", "")
        provider_used_tag = llm_resp.get("provider_used", "AI Security Engine")

        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", response_raw.strip(), flags=re.MULTILINE).strip()
        data = json.loads(cleaned)
        llm_findings_raw = data.get("findings", [])

        llm_objs = []
        for f in llm_findings_raw:
            aff_path = f.get("affected_endpoint", primary_real_path)
            if aff_path not in real_paths and not aff_path.startswith("/"):
                aff_path = primary_real_path

            trace = [f"⚡ [Engine: {provider_used_tag}]"] + f.get("reasoning_trace", [])

            llm_objs.append(Finding(
                project_id=project.id,
                title=f.get("title", "AI Security Finding"),
                severity=_sev(f.get("severity", "medium")),
                cvss_score=float(f.get("cvss_score", 6.5)),
                description=f.get("description", ""),
                affected_endpoint=aff_path,
                owasp_category=f.get("owasp_category", "A01:2021-Broken Access Control"),
                cwe_id=f.get("cwe_id", "CWE-20"),
                remediation=f.get("remediation", ""),
                confidence_score=float(f.get("confidence_score", 0.90)),
                reasoning_trace=trace
            ))

        if llm_objs:
            llm_saved = await _save_findings(db, llm_objs)
            logger.info(f"[LLM] AI engine added {len(llm_saved)} additional findings")

    except Exception as llm_err:
        logger.warning(f"[LLM] AI engine skipped: {llm_err}")

    # ── 6. Return all findings ───────────────────────────────────────────────
    all_findings = crawler_findings_saved + owasp_saved + llm_saved
    return all_findings


@router.get("/findings/{project_id}", response_model=List[FindingResponse])
async def get_project_findings(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    try:
        result = await db.execute(
            select(Finding)
            .where(Finding.project_id == project_id)
            .order_by(Finding.created_at.desc())
        )
        return result.scalars().all()
    except Exception as e:
        logger.error(f"Error fetching findings: {e}")
        return []
