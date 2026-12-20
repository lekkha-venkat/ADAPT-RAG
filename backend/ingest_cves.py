import asyncio
import sys
import argparse
import logging
from app.services.cve_ingestor import CVEIngestor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


async def main(cve_dir: str, batch_size: int):
    print("=" * 65)
    print("      ADAPT Platform - Bulk CVE Vector Ingestion Service")
    print("=" * 65)
    print(f"Target Directory: {cve_dir}")
    print(f"Batch Size:       {batch_size}")
    print("Connecting to Qdrant Vector Store...")

    ingestor = CVEIngestor()
    result = await ingestor.batch_ingest_directory(cve_dir, batch_size=batch_size)

    print("\n" + "=" * 65)
    print("               Ingestion Job Completed!")
    print("=" * 65)
    print(f"Total CVE Files Found:  {result['total_found']}")
    print(f"Successfully Ingested: {result['processed']}")
    print(f"Errors/Skipped:        {result['errors']}")
    print(f"Qdrant Collection:     {result['collection']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bulk ingest CVE JSON files into Qdrant Vector DB.")
    parser.add_argument("--path", required=True, help="Absolute path to directory containing CVE JSON files")
    parser.add_argument("--batch-size", type=int, default=500, help="Batch size for vector upserts (default: 500)")

    args = parser.parse_args()
    asyncio.run(main(args.path, args.batch_size))
