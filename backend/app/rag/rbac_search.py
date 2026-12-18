import json
from pathlib import Path
from typing import List, Dict

RUNBOOKS_PATH = Path(__file__).resolve().parents[3] / "data" / "runbooks" / "seed_runbooks.json"


def load_seed_runbooks() -> List[Dict]:
    if not RUNBOOKS_PATH.exists():
        return []
    with open(RUNBOOKS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def search_runbooks_rbac(query: str, user_role: str, top_k: int = 3) -> List[Dict]:
    """
    Pre-retrieval RBAC filter: restricts candidate runbooks to those
    explicitly authorized for `user_role` BEFORE ranking by relevance.
    (Designed to swap seamlessly to pgvector cosine similarity in production.)
    """
    runbooks = load_seed_runbooks()

    # Step 1: Pre-retrieval RBAC gate — unauthorized docs are excluded first
    authorized = [rb for rb in runbooks if user_role in rb.get("allowed_roles", [])]

    # Step 2: Simple keyword relevance ranking over authorized chunks only
    query_terms = set(query.lower().split())
    scored = []
    for idx, rb in enumerate(authorized, start=1):
        haystack = f"{rb['runbook_name']} {rb['section']} {rb['content']}".lower()
        score = sum(1 for term in query_terms if term in haystack)
        if score > 0:
            scored.append({
                "chunk_id": f"RB-{idx:03d}",
                "runbook_name": rb["runbook_name"],
                "section": rb["section"],
                "classification": rb["classification"],
                "score": score,
                "content": rb["content"],
            })

    scored.sort(key=lambda x: x["score"], reverse=True)
    return scored[:top_k]