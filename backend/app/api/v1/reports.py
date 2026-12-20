from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.db.session import get_db
from app.models.domain import User, Project, Finding, Report
from app.schemas.dto import ReportCreateRequest, ReportResponse
from app.api.v1.auth import get_current_user

router = APIRouter(prefix="/reports", tags=["Report Management"])


@router.post("/generate", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
async def generate_report(
    request: ReportCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(Project).where(Project.id == request.project_id, Project.owner_id == current_user.id)
    )
    project = result.scalars().first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    findings_result = await db.execute(
        select(Finding).where(Finding.project_id == request.project_id)
    )
    findings = findings_result.scalars().all()

    # Generate Markdown Report Content
    content = f"# Security Assessment Report: {project.name}\n\n"
    content += f"**Environment:** {project.target_environment}\n"
    content += f"**Report Type:** {request.report_type.upper()}\n"
    content += f"**Total Findings:** {len(findings)}\n\n"
    content += "## Executive Summary\n"
    content += "This report outlines application security analysis findings, OWASP/CWE mappings, and recommended remediations.\n\n"
    content += "## Findings Breakdown\n\n"
    for idx, f in enumerate(findings, 1):
        content += f"### {idx}. {f.title} ({f.severity.upper()})\n"
        content += f"- **CVSS Score:** {f.cvss_score}\n"
        content += f"- **OWASP Mapping:** {f.owasp_category or 'N/A'}\n"
        content += f"- **CWE ID:** {f.cwe_id or 'N/A'}\n"
        content += f"- **Affected Endpoint:** `{f.affected_endpoint}`\n"
        content += f"- **Description:** {f.description}\n"
        content += f"- **Remediation:** {f.remediation}\n\n"

    report = Report(
        project_id=project.id,
        title=request.title,
        report_type=request.report_type,
        format=request.format,
        content=content
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)
    return report
