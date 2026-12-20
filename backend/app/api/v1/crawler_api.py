import csv
import json
import io
from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from sqlalchemy.orm import selectinload
from app.db.session import get_db
from app.models.domain import User, Project, CrawlJob, CrawledPage, Finding, SeverityLevel, Asset, Endpoint
from app.schemas.dto import CrawlStartRequest, CrawlJobResponse, CrawledPageResponse
from app.api.v1.auth import get_current_user
from app.services.advanced_crawler import AdvancedWebCrawler

router = APIRouter(prefix="/crawler", tags=["Advanced Web Crawler"])


@router.post("/start", response_model=CrawlJobResponse, status_code=status.HTTP_201_CREATED)
async def start_crawl_job(
    request: CrawlStartRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Verify project ownership
    result = await db.execute(
        select(Project).where(Project.id == request.project_id, Project.owner_id == current_user.id)
    )
    project = result.scalars().first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Create CrawlJob record
    job = CrawlJob(
        project_id=project.id,
        target_url=request.target_url,
        status="running",
        config={
            "max_depth": request.max_depth,
            "max_pages": request.max_pages,
            "use_js_rendering": request.use_js_rendering,
            "device_emulation": request.device_emulation,
            "proxy_url": request.proxy_url,
            "honor_robots_txt": request.honor_robots_txt,
            "rate_limit_delay": request.rate_limit_delay,
        }
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    # Initialize Advanced Crawler
    crawler = AdvancedWebCrawler(
        max_depth=request.max_depth,
        max_pages=request.max_pages,
        use_js_rendering=request.use_js_rendering,
        device_emulation=request.device_emulation,
        proxy_url=request.proxy_url,
        auth_bearer_token=request.auth_bearer_token,
        honor_robots_txt=request.honor_robots_txt,
        rate_limit_delay=request.rate_limit_delay,
    )

    try:
        crawl_results = await crawler.crawl(request.target_url)

        # Store crawled pages
        for cp in crawl_results.get("crawled_pages", []):
            page_obj = CrawledPage(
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
                network_requests=crawl_results.get("network_requests", [])[:10],
                load_time_ms=cp.get("load_time_ms", 0.0),
            )
            db.add(page_obj)

        # Store Discovered Endpoints into Asset Catalog
        discovered_eps = crawl_results.get("endpoints", [])
        if discovered_eps:
            asset_res = await db.execute(
                select(Asset).where(Asset.project_id == project.id)
            )
            existing_asset = asset_res.scalars().first()
            if not existing_asset:
                asset = Asset(
                    project_id=project.id,
                    name=f"Advanced Surface ({request.target_url})",
                    asset_type="advanced_crawler",
                    spec_content={"target_url": request.target_url, "endpoints_count": len(discovered_eps)},
                    endpoint_count=len(discovered_eps)
                )
                db.add(asset)
                await db.commit()
                await db.refresh(asset)
                for ep in discovered_eps:
                    db.add(Endpoint(
                        asset_id=asset.id,
                        path=ep["path"],
                        method=ep["method"],
                        summary=f"HTTP {ep['status']} — {ep.get('content_type', 'unknown')}",
                        auth_required=ep.get("auth_required", False),
                        attack_surface_tags=["advanced_crawled", f"http-{ep['status']}"]
                    ))

        # Store Automated Security Findings
        findings_count = 0
        for f in crawl_results.get("automated_findings", []):
            sev_str = f.get("severity", "medium").lower().strip()
            sev_enum = SeverityLevel.MEDIUM
            if sev_str == "critical":
                sev_enum = SeverityLevel.CRITICAL
            elif sev_str == "high":
                sev_enum = SeverityLevel.HIGH
            elif sev_str == "low":
                sev_enum = SeverityLevel.LOW

            finding = Finding(
                project_id=project.id,
                title=f.get("title", "Security Finding"),
                severity=sev_enum,
                cvss_score=float(f.get("cvss_score", 5.0)),
                description=f.get("description", ""),
                affected_endpoint=f.get("affected_endpoint", "/"),
                owasp_category=f.get("owasp_category", "A05:2021-Security Misconfiguration"),
                cwe_id=f.get("cwe_id", "CWE-16"),
                remediation=f.get("remediation", ""),
                confidence_score=float(f.get("confidence_score", 1.0)),
                reasoning_trace=["🌐 [Engine: Advanced Web Crawler & Attack Surface Intelligence]"] + f.get("reasoning_trace", [])
            )
            db.add(finding)
            findings_count += 1

        # Update Job Status
        job.status = "completed"
        job.pages_crawled = crawl_results.get("total_pages_crawled", 0)
        job.endpoints_found = len(discovered_eps)
        job.findings_count = findings_count
        job.completed_at = datetime.utcnow()

        await db.commit()

    except Exception as e:
        job.status = "failed"
        job.error_message = str(e)
        job.completed_at = datetime.utcnow()
        await db.commit()

    # Re-query job with loaded pages relationship
    job_res = await db.execute(
        select(CrawlJob).options(selectinload(CrawlJob.pages)).where(CrawlJob.id == job.id)
    )
    return job_res.scalars().first()


@router.get("/jobs/project/{project_id}", response_model=List[CrawlJobResponse])
async def list_project_crawl_jobs(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(CrawlJob)
        .options(selectinload(CrawlJob.pages))
        .where(CrawlJob.project_id == project_id)
        .order_by(CrawlJob.created_at.desc())
    )
    return result.scalars().all()


@router.get("/jobs/{job_id}", response_model=CrawlJobResponse)
async def get_crawl_job(
    job_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(CrawlJob).options(selectinload(CrawlJob.pages)).where(CrawlJob.id == job_id)
    )
    job = result.scalars().first()
    if not job:
        raise HTTPException(status_code=404, detail="Crawl job not found")
    return job


@router.get("/jobs/{job_id}/export")
async def export_crawl_job(
    job_id: str,
    format: str = "json",
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(CrawlJob).where(CrawlJob.id == job_id))
    job = result.scalars().first()
    if not job:
        raise HTTPException(status_code=404, detail="Crawl job not found")

    pages_res = await db.execute(select(CrawledPage).where(CrawledPage.job_id == job_id))
    pages = pages_res.scalars().all()

    if format.lower() == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["URL", "Path", "Status", "Title", "Category", "Content Type", "Duplicate", "Load Time (ms)"])
        for p in pages:
            writer.writerow([p.url, p.path, p.status_code, p.page_title, p.page_category, p.content_type, p.is_duplicate, p.load_time_ms])
        
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=crawl_export_{job_id[:8]}.csv"}
        )

    # Default JSON Export
    data = {
        "job_id": job.id,
        "target_url": job.target_url,
        "status": job.status,
        "pages_crawled": job.pages_crawled,
        "endpoints_found": job.endpoints_found,
        "created_at": job.created_at.isoformat(),
        "pages": [
            {
                "url": p.url,
                "path": p.path,
                "status_code": p.status_code,
                "page_title": p.page_title,
                "page_category": p.page_category,
                "content_type": p.content_type,
                "is_duplicate": p.is_duplicate,
                "extracted_links": p.extracted_links,
                "load_time_ms": p.load_time_ms,
            }
            for p in pages
        ]
    }
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=crawl_export_{job_id[:8]}.json"}
    )
