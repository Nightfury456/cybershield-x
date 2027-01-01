"""FAISS vector index and retrieval pipeline over CyberShield X cybersecurity knowledge base."""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

os.environ.setdefault("KMP_DUPLICATE_LIB_OK", "TRUE")


def _get_faiss():
    import faiss  # noqa: WPS433

    return faiss

ROOT_DIR = Path(__file__).resolve().parents[3]
KNOWLEDGE_DIR = ROOT_DIR / "knowledge_base"
FAISS_INDEX_PATH = ROOT_DIR / "models" / "rag_knowledge.faiss"
CHUNKS_META_PATH = ROOT_DIR / "models" / "rag_chunks.json"
VECTORIZER_PATH = ROOT_DIR / "models" / "rag_vectorizer.joblib"


def _load_and_chunk_markdown(kb_dir: Path = KNOWLEDGE_DIR) -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    if not kb_dir.exists():
        return chunks

    for md_path in sorted(kb_dir.glob("*.md")):
        raw = md_path.read_text(encoding="utf-8")
        doc_title = md_path.stem.replace("_", " ").title()
        # Split on level-2 headings while preserving heading context
        sections = re.split(r"(?m)^##\s+", raw)
        for idx, section in enumerate(sections):
            cleaned = section.strip()
            if not cleaned:
                continue
            lines = cleaned.splitlines()
            first_line = lines[0].lstrip("# ").strip()
            body = "\n".join(lines[1:]).strip() if len(lines) > 1 else cleaned
            if not body:
                continue
            chunks.append(
                {
                    "chunk_id": f"{md_path.stem}#{idx}",
                    "source_file": md_path.name,
                    "doc_title": doc_title,
                    "section_title": first_line,
                    "content": f"{first_line}\n{body}",
                }
            )
    return chunks


def build_knowledge_index(
    kb_dir: Path = KNOWLEDGE_DIR,
    index_path: Path = FAISS_INDEX_PATH,
    chunks_path: Path = CHUNKS_META_PATH,
    vectorizer_path: Path = VECTORIZER_PATH,
) -> dict[str, Any]:
    """Chunk knowledge base documents, compute L2-normalized embeddings, and save FAISS index."""
    chunks = _load_and_chunk_markdown(kb_dir)
    if not chunks:
        raise ValueError(f"No markdown knowledge chunks found in {kb_dir}")

    faiss = _get_faiss()
    texts = [c["content"] for c in chunks]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=2048)
    matrix = vectorizer.fit_transform(texts).toarray().astype(np.float32)
    faiss.normalize_L2(matrix)

    index = faiss.IndexFlatIP(matrix.shape[1])
    index.add(matrix)

    index_path.parent.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(index_path))
    joblib.dump(vectorizer, vectorizer_path)
    chunks_path.write_text(json.dumps(chunks, indent=2), encoding="utf-8")

    return {
        "documents": len({c["source_file"] for c in chunks}),
        "chunks": len(chunks),
        "dimension": int(matrix.shape[1]),
        "index_path": str(index_path),
    }


@lru_cache(maxsize=1)
def _load_rag_assets() -> tuple[Any, Any, list[dict[str, Any]]]:
    faiss = _get_faiss()
    if not (FAISS_INDEX_PATH.exists() and CHUNKS_META_PATH.exists() and VECTORIZER_PATH.exists()):
        build_knowledge_index()
    index = faiss.read_index(str(FAISS_INDEX_PATH))
    vectorizer = joblib.load(VECTORIZER_PATH)
    chunks = json.loads(CHUNKS_META_PATH.read_text(encoding="utf-8"))
    return index, vectorizer, chunks


def clear_rag_cache() -> None:
    _load_rag_assets.cache_clear()


def search_knowledge_base(query: str, top_k: int = 4) -> list[dict[str, Any]]:
    """Retrieve top-k cybersecurity knowledge chunks with cosine similarity scores."""
    faiss = _get_faiss()
    index, vectorizer, chunks = _load_rag_assets()
    q_vec = vectorizer.transform([query]).toarray().astype(np.float32)
    faiss.normalize_L2(q_vec)

    k = min(top_k, len(chunks))
    scores, indices = index.search(q_vec, k)
    results: list[dict[str, Any]] = []
    for score, idx in zip(scores[0], indices[0]):
        if idx < 0 or idx >= len(chunks):
            continue
        chunk = chunks[idx]
        results.append(
            {
                "chunk_id": chunk["chunk_id"],
                "source_file": chunk["source_file"],
                "section_title": chunk["section_title"],
                "similarity_score": round(float(max(0.0, score)), 4),
                "content": chunk["content"],
            }
        )
    return results


def list_knowledge_documents() -> dict[str, Any]:
    """Return summary of all indexed knowledge base documents for UI inspection."""
    _, _, chunks = _load_rag_assets()
    by_file: dict[str, list[str]] = {}
    for ch in chunks:
        by_file.setdefault(ch["source_file"], []).append(ch["section_title"])
    return {
        "total_documents": len(by_file),
        "total_chunks": len(chunks),
        "documents": [
            {"source_file": fname, "sections": sections, "chunk_count": len(sections)}
            for fname, sections in by_file.items()
        ],
    }
