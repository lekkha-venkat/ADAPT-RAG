import os
import json
import logging
from typing import Dict, Any, List, Tuple
from qdrant_client import AsyncQdrantClient
from qdrant_client.http import models
from app.core.config import settings
from app.services.embedding_service import embed_texts

logger = logging.getLogger(__name__)

CVE_COLLECTION_NAME = "cve_knowledge"


class CVEIngestor:
    def __init__(self, qdrant_url: str = settings.QDRANT_URL):
        self.client = AsyncQdrantClient(url=qdrant_url)

    async def ensure_cve_collection(self, vector_size: int = 384):
        """Ensure Qdrant collection for CVE records exists with payload indexes."""
        collections = await self.client.get_collections()
        collection_names = [c.name for c in collections.collections]

        if CVE_COLLECTION_NAME not in collection_names:
            logger.info(f"Creating Qdrant collection: {CVE_COLLECTION_NAME}")
            await self.client.create_collection(
                collection_name=CVE_COLLECTION_NAME,
                vectors_config=models.VectorParams(
                    size=vector_size,
                    distance=models.Distance.COSINE
                )
            )

            # Create payload indexes for fast filtering
            await self.client.create_payload_index(
                collection_name=CVE_COLLECTION_NAME,
                field_name="cve_id",
                field_schema=models.PayloadSchemaType.KEYWORD,
            )
            await self.client.create_payload_index(
                collection_name=CVE_COLLECTION_NAME,
                field_name="cwe_ids",
                field_schema=models.PayloadSchemaType.KEYWORD,
            )
            await self.client.create_payload_index(
                collection_name=CVE_COLLECTION_NAME,
                field_name="cvss_score",
                field_schema=models.PayloadSchemaType.FLOAT,
            )

    @staticmethod
    def parse_cve_file(file_path: str) -> Tuple[str, Dict[str, Any]]:
        """Parses CVE JSON file (supports CVE JSON v5.0 and v4.0 standards)."""
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)

        cve_id = ""
        description = ""
        cvss_score = 0.0
        cwe_ids = []
        vendor_products = []

        # Handle CVE JSON v5.0
        if "cveMetadata" in data:
            cve_id = data["cveMetadata"].get("cveId", "")
            containers = data.get("containers", {}).get("cna", {})
            
            # Extract description
            descs = containers.get("descriptions", [])
            if descs:
                description = descs[0].get("value", "")

            # Extract CVSS Metrics
            metrics = containers.get("metrics", [])
            for m in metrics:
                if "cvssV3_1" in m:
                    cvss_score = m["cvssV3_1"].get("baseScore", 0.0)
                    break
                elif "cvssV3_0" in m:
                    cvss_score = m["cvssV3_0"].get("baseScore", 0.0)
                    break

            # Extract CWE IDs
            problem_types = containers.get("problemTypes", [])
            for pt in problem_types:
                for desc in pt.get("descriptions", []):
                    cwe = desc.get("cweId") or desc.get("description")
                    if cwe and "CWE" in cwe.upper():
                        cwe_ids.append(cwe.upper())

        # Handle CVE JSON v4.0 (NVD format)
        elif "cve" in data or "CVE_data_meta" in data:
            cve_meta = data.get("CVE_data_meta", {}) or data.get("cve", {}).get("CVE_data_meta", {})
            cve_id = cve_meta.get("ID", "")
            
            # Extract description
            desc_data = data.get("description", {}).get("description_data", [])
            if desc_data:
                description = desc_data[0].get("value", "")

            # Impact / CVSS
            impact = data.get("impact", {})
            if "baseMetricV3" in impact:
                cvss_score = impact["baseMetricV3"].get("cvssV3", {}).get("baseScore", 0.0)

        if not cve_id:
            cve_id = os.path.basename(file_path).replace(".json", "")

        payload = {
            "cve_id": cve_id,
            "description": description,
            "cvss_score": cvss_score,
            "cwe_ids": list(set(cwe_ids)),
            "source_file": os.path.basename(file_path)
        }

        # Form text to embed
        embed_text = f"CVE ID: {cve_id}\nCVSS: {cvss_score}\nCWE: {', '.join(cwe_ids)}\nDescription: {description}"
        return embed_text, payload

    async def batch_ingest_directory(
        self,
        directory_path: str,
        batch_size: int = 500
    ) -> Dict[str, Any]:
        """Scans directory for CVE JSON files and streams them into Qdrant in batches."""
        await self.ensure_cve_collection()

        import gzip

        checkpoint_path = "/app/ingestion_checkpoint.json"
        processed_files = set()
        if os.path.exists(checkpoint_path):
            try:
                with open(checkpoint_path, "r", encoding="utf-8") as f:
                    processed_files = set(json.load(f))
                logger.info(f"Checkpoint loaded: {len(processed_files)} files will be skipped.")
            except Exception as e:
                logger.warning(f"Failed to load checkpoint file: {e}. Starting fresh.")

        json_files = []
        for root, _, files in os.walk(directory_path):
            for file in files:
                f_lower = file.lower()
                if f_lower.endswith(".json") or f_lower.endswith(".json.gz"):
                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, directory_path)
                    if rel_path not in processed_files:
                        json_files.append((full_path, rel_path))

        total_files = len(json_files)
        logger.info(f"Found {total_files} new/unprocessed CVE files across all subdirectories.")

        processed_count = 0
        error_count = 0

        # --- Parse files in batches, then embed + upsert ---
        parse_batch: List[Tuple[str, Dict[str, Any], str]] = []  # (embed_text, payload, rel_path)

        async def flush_batch(batch: List[Tuple[str, Dict[str, Any], str]]) -> int:
            """Embed and upsert one batch. Returns count of successfully ingested records."""
            if not batch:
                return 0
            texts = [item[0] for item in batch]
            payloads = [item[1] for item in batch]
            rel_paths = [item[2] for item in batch]

            # Real semantic embeddings via fastembed (BAAI/bge-small-en-v1.5)
            vectors = embed_texts(texts)

            points = [
                models.PointStruct(
                    id=hash(payload["cve_id"]) & 0xFFFFFFFFFFFFFFFF,
                    vector=vector,
                    payload=payload,
                )
                for vector, payload in zip(vectors, payloads)
            ]
            await self.client.upsert(
                collection_name=CVE_COLLECTION_NAME,
                points=points,
            )

            # Update checkpoint file after successful upload
            for rel in rel_paths:
                processed_files.add(rel)
            try:
                with open(checkpoint_path, "w", encoding="utf-8") as f:
                    json.dump(list(processed_files), f)
            except Exception as e:
                logger.warning(f"Failed to write checkpoint file: {e}")

            return len(points)

        for idx, (file_path, rel_path) in enumerate(json_files):
            try:
                embed_text, payload = self.parse_cve_file(file_path)
                parse_batch.append((embed_text, payload, rel_path))

                if len(parse_batch) >= batch_size:
                    processed_count += await flush_batch(parse_batch)
                    parse_batch = []
                    logger.info(f"Ingested {processed_count}/{total_files} CVE records...")

            except Exception as e:
                logger.debug(f"Skipped {file_path}: {e}")
                error_count += 1
                continue

        # Ingest remaining tail batch
        if parse_batch:
            processed_count += await flush_batch(parse_batch)
            logger.info(f"Ingested {processed_count}/{total_files} CVE records (final batch).")

        return {
            "status": "completed",
            "total_found": total_files + len(processed_files),
            "processed": processed_count,
            "errors": error_count,
            "collection": CVE_COLLECTION_NAME
        }
