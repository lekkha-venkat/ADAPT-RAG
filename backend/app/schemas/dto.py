from datetime import datetime
from typing import List, Optional, Any, Dict
from pydantic import BaseModel, EmailStr, Field
from app.models.domain import UserRole, SeverityLevel

# User & Auth Schemas
class UserBase(BaseModel):
    email: EmailStr
    full_name: str
    role: UserRole = UserRole.SECURITY_ENGINEER

class UserCreate(UserBase):
    password: str

class UserResponse(UserBase):
    id: str
    is_active: bool
    created_at: datetime
    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class TokenPayload(BaseModel):
    sub: Optional[str] = None
    type: Optional[str] = None

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

# Project Schemas
class ProjectCreate(BaseModel):
    name: str
    description: Optional[str] = None
    target_environment: str = "staging"
    tags: List[str] = []

class ProjectResponse(ProjectCreate):
    id: str
    owner_id: str
    created_at: datetime
    updated_at: datetime
    class Config:
        from_attributes = True

# Asset Schemas
class AssetCreate(BaseModel):
    project_id: str
    name: str
    asset_type: str # openapi, har, postman, graphql
    spec_content: Dict[str, Any]

class EndpointResponse(BaseModel):
    id: str
    path: str
    method: str
    summary: Optional[str]
    auth_required: bool
    attack_surface_tags: List[str]
    class Config:
        from_attributes = True

class AssetResponse(BaseModel):
    id: str
    project_id: str
    name: str
    asset_type: str
    endpoint_count: int
    created_at: datetime
    endpoints: List[EndpointResponse] = []
    class Config:
        from_attributes = True

# Analysis & Finding Schemas
class SecurityAnalysisRequest(BaseModel):
    project_id: str
    asset_id: Optional[str] = None
    target_endpoints: List[str] = []
    llm_provider: Optional[str] = None
    owasp_top10_focus: bool = True
    cwe_check: bool = True

class FindingResponse(BaseModel):
    id: str
    project_id: str
    title: str
    severity: SeverityLevel
    cvss_score: float
    description: str
    affected_endpoint: Optional[str]
    owasp_category: Optional[str]
    cwe_id: Optional[str]
    remediation: str
    confidence_score: float
    reasoning_trace: List[Any]
    created_at: datetime
    class Config:
        from_attributes = True

# Knowledge Document Schemas
class KnowledgeQueryRequest(BaseModel):
    query: str
    source_filter: Optional[List[str]] = None
    top_k: int = 5

class KnowledgeSearchResult(BaseModel):
    external_id: str
    source: str
    title: str
    content: str
    similarity_score: float
    cvss_score: Optional[float] = None
    cwe_ids: List[str] = []

# Report Schemas
class ReportCreateRequest(BaseModel):
    project_id: str
    title: str
    report_type: str # executive, technical, developer, compliance
    format: str # pdf, html, markdown, json

class ReportResponse(BaseModel):
    id: str
    project_id: str
    title: str
    report_type: str
    format: str
    content: str
    created_at: datetime
    class Config:
        from_attributes = True


# Advanced Crawler Schemas
class CrawlStartRequest(BaseModel):
    project_id: str
    target_url: str
    max_depth: int = Field(default=3, ge=1, le=10)
    max_pages: int = Field(default=25, ge=1, le=200)
    use_js_rendering: bool = False
    device_emulation: str = "desktop" # desktop, mobile
    proxy_url: Optional[str] = None
    honor_robots_txt: bool = True
    rate_limit_delay: float = 0.1
    auth_bearer_token: Optional[str] = None


class CrawledPageResponse(BaseModel):
    id: str
    job_id: str
    url: str
    path: str
    status_code: int
    page_title: Optional[str] = None
    content_type: Optional[str] = None
    is_duplicate: bool = False
    page_category: Optional[str] = None
    extracted_links: List[str] = []
    network_requests: List[Dict[str, Any]] = []
    load_time_ms: float = 0.0
    created_at: datetime
    class Config:
        from_attributes = True


class CrawlJobResponse(BaseModel):
    id: str
    project_id: str
    target_url: str
    status: str
    config: Dict[str, Any] = {}
    pages_crawled: int = 0
    endpoints_found: int = 0
    findings_count: int = 0
    error_message: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None
    pages: List[CrawledPageResponse] = []
    class Config:
        from_attributes = True

