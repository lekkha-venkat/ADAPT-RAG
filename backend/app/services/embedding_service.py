"""
Embedding Service — wraps fastembed for CPU-based semantic vector generation.

Model: BAAI/bge-small-en-v1.5
  - 384 dimensions  (matches existing Qdrant collection)
  - ~130 MB download (cached after first run)
  - Runs entirely on CPU, no GPU required
  - Optimised for retrieval / semantic search tasks
"""

import os
import ssl
import logging
from typing import List

logger = logging.getLogger(__name__)

# Configure SSL certificates for restricted / college networks
for ca_path in [
    "/etc/ssl/certs/ca-certificates.crt",
    "/usr/local/share/ca-certificates/college-ca.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
]:
    if os.path.exists(ca_path):
        os.environ["SSL_CERT_FILE"] = ca_path
        os.environ["REQUESTS_CA_BUNDLE"] = ca_path
        os.environ["CURL_CA_BUNDLE"] = ca_path
        break

# Allow unverified HTTPS context for HuggingFace model download on proxy/institutional networks
try:
    ssl._create_default_https_context = ssl._create_unverified_context
except AttributeError:
    pass

# Disable symlinks warnings from huggingface_hub on Windows / virtual filesystems
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

# Singleton — model is loaded once when the service is first used
_model = None


def _get_model():
    global _model
    if _model is None:
        logger.info("Loading fastembed model BAAI/bge-small-en-v1.5...")
        try:
            from fastembed import TextEmbedding
            _model = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
            logger.info("Embedding model loaded successfully.")
        except Exception as e:
            logger.error(f"Failed to load fastembed model: {e}")
            raise e
    return _model


def embed_texts(texts: List[str]) -> List[List[float]]:
    """
    Embed a list of strings and return a list of 384-dim float vectors.
    Uses fastembed batch processing for efficiency.
    """
    model = _get_model()
    embeddings = list(model.embed(texts))
    return [emb.tolist() for emb in embeddings]


def embed_query(text: str) -> List[float]:
    """
    Embed a single query string and return a 384-dim float vector.
    Optimised for query-side encoding (uses passage-prefix for bge models).
    """
    model = _get_model()
    embeddings = list(model.query_embed([text]))
    return embeddings[0].tolist()
