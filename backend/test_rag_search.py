import asyncio
from qdrant_client import AsyncQdrantClient
from app.services.embedding_service import embed_query
from app.services.cve_ingestor import CVE_COLLECTION_NAME
from app.core.config import settings

async def test():
    client = AsyncQdrantClient(url=settings.QDRANT_URL)
    query = "SQL injection vulnerability in WordPress plugin"
    print(f"Embedding query: '{query}'...")
    try:
        vector = embed_query(query)
        print("Vector generated successfully. Length:", len(vector))
        print("Searching Qdrant...")
        results = await client.search(
            collection_name=CVE_COLLECTION_NAME,
            query_vector=vector,
            limit=5,
            with_payload=True
        )
        print("\n--- Search Results ---")
        for i, res in enumerate(results):
            payload = res.payload
            print(f"\n[{i+1}] Score: {res.score:.4f}")
            print(f"    CVE: {payload.get('cve_id')}")
            print(f"    CWE: {payload.get('cwe_ids')}")
            print(f"    CVSS: {payload.get('cvss_score')}")
            print(f"    Desc: {payload.get('description', '')[:200]}...")
    except Exception as e:
        print("Error during test:", e)

if __name__ == "__main__":
    asyncio.run(test())
