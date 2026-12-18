import json
import re
from pathlib import Path
from typing import List, Dict

RUNBOOKS_PATH = Path(__file__).resolve().parents[3] / "data" / "runbooks" / "seed_runbooks.json"

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from",
    "in", "is", "it", "of", "on", "or", "that", "the", "this", "to",
    "with", "alert", "potential", "requiring", "steps", "untrusted", "data",
}


def load_seed_runbooks() -> List[Dict]:
    if not RUNBOOKS_PATH.exists():
        return []
    with open(RUNBOOKS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def search_runbooks_rbac(query: str, user_role: str, top_k: int = 3) -> List[Dict]:
    """
    Pre-retrieval RBAC filter: restricts candidate runbooks to those
    explicitly authorized for `user_role` BEFORE ranking by whole-word relevance.
    """
    runbooks = load_seed_runbooks()

    # Step 1: Pre-retrieval RBAC gate — unauthorized docs are excluded first
    authorized = [rb for rb in runbooks if user_role in rb.get("allowed_roles", [])]

    # Step 2: Whole-word tokenization (prevents 'war' matching inside 'awareness')
    query_tokens = {
        t for t in re.findall(r"[a-z0-9]+", query.lower())
        if t not in STOP_WORDS and len(t) > 2
    }

    scored = []
    for idx, rb in enumerate(authorized, start=1):
        haystack_tokens = set(re.findall(r"[a-z0-9]+", f"{rb['runbook_name']} {rb['section']} {rb['content']}".lower()))
        score = len(query_tokens & haystack_tokens)
        if score >= 2:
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