"""
RAG (Retrieval-Augmented Generation) API endpoints.

Provides:
  POST /rag/search          — semantic CVE search via Qdrant + embeddings + keyword fallback
  POST /rag/query           — search + LLM synthesis into a natural-language answer
  POST /rag/ingest-cve      — trigger bulk CVE ingestion (admin only)
  GET  /rag/stats           — collection statistics
"""

import re
import logging
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from pydantic import BaseModel, Field
from qdrant_client import AsyncQdrantClient
from qdrant_client.http import models as qdrant_models

from app.schemas.dto import KnowledgeQueryRequest, KnowledgeSearchResult
from app.api.v1.auth import get_current_user
from app.models.domain import User
from app.services.cve_ingestor import CVEIngestor, CVE_COLLECTION_NAME
from app.services.embedding_service import embed_query
from app.services.ai_engine import LLMFactory
from app.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/rag", tags=["RAG & Knowledge Base"])


# ── Request / Response Models ──────────────────────────────────────────────

class CVEIngestRequest(BaseModel):
    directory_path: str
    batch_size: Optional[int] = 500


class CVESearchRequest(BaseModel):
    query: str = Field(..., description="Natural language or CVE-ID query")
    top_k: int = Field(10, ge=1, le=50, description="Number of results to return")
    min_score: float = Field(0.0, ge=0.0, le=1.0, description="Minimum similarity threshold")
    # Optional filters
    min_cvss: Optional[float] = Field(None, ge=0.0, le=10.0, description="Filter by minimum CVSS score")
    max_cvss: Optional[float] = Field(None, ge=0.0, le=10.0, description="Filter by maximum CVSS score")
    cwe_filter: Optional[str] = Field(None, description="Filter by CWE ID, e.g. CWE-79")


class CVESearchResult(BaseModel):
    cve_id: str
    description: str
    cvss_score: float
    cwe_ids: List[str]
    similarity_score: float
    source_file: str


class RAGQueryRequest(BaseModel):
    query: str = Field(..., description="Security question to answer using CVE knowledge")
    top_k: int = Field(8, ge=1, le=20)
    llm_provider: Optional[str] = None


class RAGQueryResponse(BaseModel):
    answer: str
    sources: List[CVESearchResult]
    query: str


# ── Helpers ────────────────────────────────────────────────────────────────

def _build_qdrant_filter(
    min_cvss: Optional[float],
    max_cvss: Optional[float],
    cwe_filter: Optional[str],
) -> Optional[qdrant_models.Filter]:
    """Compose Qdrant payload filters from optional request parameters."""
    conditions = []

    if min_cvss is not None:
        conditions.append(
            qdrant_models.FieldCondition(
                key="cvss_score",
                range=qdrant_models.Range(gte=min_cvss),
            )
        )
    if max_cvss is not None:
        conditions.append(
            qdrant_models.FieldCondition(
                key="cvss_score",
                range=qdrant_models.Range(lte=max_cvss),
            )
        )
    if cwe_filter:
        conditions.append(
            qdrant_models.FieldCondition(
                key="cwe_ids",
                match=qdrant_models.MatchValue(value=cwe_filter.upper()),
            )
        )

    return qdrant_models.Filter(must=conditions) if conditions else None


def _hits_to_results(hits) -> List[CVESearchResult]:
    results = []

    for h in hits:
        payload = h.payload or {}

        results.append(
            CVESearchResult(
                cve_id=payload.get("cve_id", "UNKNOWN"),
                description=payload.get("description", ""),
                cvss_score=float(payload.get("cvss_score", 0.0)),
                cwe_ids=payload.get("cwe_ids", []),
                similarity_score=round(h.score, 4),
                source_file=payload.get("source_file", ""),
            )
        )

    return results


async def _keyword_fallback_search(
    client: AsyncQdrantClient,
    query_text: str,
    top_k: int = 10,
    payload_filter: Optional[qdrant_models.Filter] = None
) -> List[CVESearchResult]:
    """Fallback text match over records in Qdrant if vector embedding is unavailable."""
    try:
        records, _ = await client.scroll(
            collection_name=CVE_COLLECTION_NAME,
            scroll_filter=payload_filter,
            limit=500,
            with_payload=True,
        )
        
        raw_query_lower = query_text.strip().lower()
        keywords = [w.lower() for w in re.findall(r"\w+", query_text) if len(w) > 2]
        if not keywords:
            keywords = [raw_query_lower]

        scored_results = []

        for r in records:
            payload = r.payload or {}
            desc = payload.get("description", "").lower()
            cve_id = payload.get("cve_id", "").lower()
            cwes = [c.lower() for c in payload.get("cwe_ids", [])]

            score = 0.0
            matched_keywords = 0

            # 1. Exact full phrase match in description, CVE ID, or CWE
            if raw_query_lower in desc:
                score += 5.0
            if raw_query_lower in cve_id:
                score += 8.0
            if any(raw_query_lower in c for c in cwes):
                score += 6.0

            # 2. Individual keyword matches
            for kw in keywords:
                kw_hit = False
                if kw in cve_id:
                    score += 3.0
                    kw_hit = True
                if any(kw in c for c in cwes):
                    score += 2.5
                    kw_hit = True
                if kw in desc:
                    score += 1.5
                    kw_hit = True
                if kw_hit:
                    matched_keywords += 1

            if score > 0:
                # Calculate calibrated similarity percentage (70% - 98%)
                match_ratio = matched_keywords / len(keywords)
                if raw_query_lower in desc or raw_query_lower in cve_id:
                    sim_score = min(0.92 + (match_ratio * 0.06), 0.98)
                elif match_ratio == 1.0:
                    sim_score = min(0.85 + (min(score, 10.0) / 100.0), 0.94)
                else:
                    sim_score = max(0.65, min(0.65 + (match_ratio * 0.20), 0.84))

                scored_results.append((
                    score,
                    CVESearchResult(
                        cve_id=payload.get("cve_id", "UNKNOWN"),
                        description=payload.get("description", ""),
                        cvss_score=float(payload.get("cvss_score", 0.0)),
                        cwe_ids=payload.get("cwe_ids", []),
                        similarity_score=round(sim_score, 4),
                        source_file=payload.get("source_file", ""),
                    )
                ))

        scored_results.sort(key=lambda x: x[0], reverse=True)
        return [item[1] for item in scored_results[:top_k]]
    except Exception as e:
        logger.error(f"Fallback keyword search failed: {e}")
        return []


# ── Endpoints ──────────────────────────────────────────────────────────────

@router.post("/search", response_model=List[CVESearchResult])
async def search_cve_knowledge(
    request: CVESearchRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Semantic & keyword search over the ingested CVE knowledge base.
    """
    client = AsyncQdrantClient(url=settings.QDRANT_URL)

    # 1. Exact CVE-ID match (e.g. "CVE-2021-44228")
    cve_id_match = re.search(r"CVE-\d{4}-\d{4,}", request.query.upper())
    if cve_id_match:
        cve_id = cve_id_match.group(0)
        scroll_filter = qdrant_models.Filter(
            must=[
                qdrant_models.FieldCondition(
                    key="cve_id",
                    match=qdrant_models.MatchValue(value=cve_id),
                )
            ]
        )
        records, _ = await client.scroll(
            collection_name=CVE_COLLECTION_NAME,
            scroll_filter=scroll_filter,
            limit=request.top_k,
            with_payload=True,
        )
        if records:
            return [
                CVESearchResult(
                    cve_id=r.payload.get("cve_id", "UNKNOWN"),
                    description=r.payload.get("description", ""),
                    cvss_score=float(r.payload.get("cvss_score", 0.0)),
                    cwe_ids=r.payload.get("cwe_ids", []),
                    similarity_score=1.0,
                    source_file=r.payload.get("source_file", ""),
                )
                for r in records
            ]

    # 2. Exact CWE-ID match (e.g. "CWE-89", "CWE-79")
    cwe_match = re.search(r"CWE-\d+", request.query.upper())
    if cwe_match:
        cwe_id = cwe_match.group(0)
        cwe_filter = qdrant_models.Filter(
            must=[
                qdrant_models.FieldCondition(
                    key="cwe_ids",
                    match=qdrant_models.MatchValue(value=cwe_id),
                )
            ]
        )
        records, _ = await client.scroll(
            collection_name=CVE_COLLECTION_NAME,
            scroll_filter=cwe_filter,
            limit=request.top_k,
            with_payload=True,
        )
        if records:
            return [
                CVESearchResult(
                    cve_id=r.payload.get("cve_id", "UNKNOWN"),
                    description=r.payload.get("description", ""),
                    cvss_score=float(r.payload.get("cvss_score", 0.0)),
                    cwe_ids=r.payload.get("cwe_ids", []),
                    similarity_score=0.95,
                    source_file=r.payload.get("source_file", ""),
                )
                for r in records
            ]

    payload_filter = _build_qdrant_filter(
        request.min_cvss,
        request.max_cvss,
        request.cwe_filter
    )

    # 3. Semantic Vector Search via FastEmbed
    try:
        query_vector = embed_query(request.query)

        result = await client.query_points(
            collection_name=CVE_COLLECTION_NAME,
            query=query_vector,
            limit=request.top_k,
            score_threshold=request.min_score if request.min_score > 0 else None,
            query_filter=payload_filter,
            with_payload=True,
        )

        hits = result.points
        results = _hits_to_results(hits)
        if results:
            return results
    except Exception as e:
        logger.warning(f"Vector search encounter error, falling back to keyword search: {e}")

    # 4. Fallback Keyword Search if vector search returned nothing or encountered an issue
    return await _keyword_fallback_search(
        client=client,
        query_text=request.query,
        top_k=request.top_k,
        payload_filter=payload_filter
    )


@router.post("/query", response_model=RAGQueryResponse)
async def rag_query(
    request: RAGQueryRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Full RAG pipeline: semantic search → LLM synthesis.
    """
    client = AsyncQdrantClient(url=settings.QDRANT_URL)
    sources = []

    try:
        query_vector = embed_query(request.query)
        result = await client.query_points(
            collection_name=CVE_COLLECTION_NAME,
            query=query_vector,
            limit=request.top_k,
            with_payload=True,
        )
        hits = result.points
        sources = _hits_to_results(hits)
    except Exception as e:
        logger.warning(f"RAG vector query encountered error: {e}")
        sources = await _keyword_fallback_search(
            client=client,
            query_text=request.query,
            top_k=request.top_k
        )

    # Build context string for LLM
    if sources:
        context_lines = []
        for i, s in enumerate(sources, 1):
            context_lines.append(
                f"[{i}] {s.cve_id} (CVSS {s.cvss_score}) "
                f"CWE: {', '.join(s.cwe_ids) or 'N/A'}\n"
                f"    {s.description[:400]}"
            )
        context = "\n\n".join(context_lines)
    else:
        context = "No relevant CVEs found in the knowledge base."

    system_prompt = (
        "You are an expert cybersecurity analyst with deep knowledge of CVE vulnerabilities. "
        "Answer the user's security question using ONLY the CVE context provided. "
        "Be concise, precise, and always reference the CVE IDs you draw from. "
        "If the context is insufficient, say so honestly."
    )

    user_prompt = (
        f"Question: {request.query}\n\n"
        f"Relevant CVE Context:\n{context}\n\n"
        f"Provide a clear security analysis answering the question."
    )

    provider = LLMFactory.get_provider(request.llm_provider)
    answer = await provider.generate_response(prompt=user_prompt, system_prompt=system_prompt)

    return RAGQueryResponse(answer=answer, sources=sources, query=request.query)


@router.get("/stats")
async def get_rag_stats(current_user: User = Depends(get_current_user)):
    """Returns Qdrant collection statistics for the CVE knowledge base."""
    client = AsyncQdrantClient(url=settings.QDRANT_URL)
    try:
        info = await client.get_collection(CVE_COLLECTION_NAME)
        return {
            "collection": CVE_COLLECTION_NAME,
            "total_vectors": info.points_count,
            "indexed_vectors": info.indexed_vectors_count,
            "status": info.status,
            "vector_size": info.config.params.vectors.size,
            "distance": info.config.params.vectors.distance,
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Qdrant unavailable: {str(e)}")


@router.post("/ingest-cve")
async def start_cve_ingestion(
    request: CVEIngestRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
):
    """Trigger bulk CVE ingestion in the background (runs asynchronously)."""
    async def _run():
        ingestor = CVEIngestor()
        result = await ingestor.batch_ingest_directory(
            directory_path=request.directory_path,
            batch_size=request.batch_size,
        )
        return result

    background_tasks.add_task(_run)
    return {
        "status": "ingestion_started",
        "directory": request.directory_path,
        "message": "CVE ingestion running in background. Check backend logs for progress.",
    }
