"""Iteration-14 retrieval mechanism (condition C) — deterministic, stdlib-only BM25-lite.

Given observed evidence, retrieve the most relevant GENERAL security-knowledge docs from
knowledge_corpus.json and generate CANDIDATE interpretations from them. A retrieved doc that
names a weakness class produces a candidate carrying the doc's applicability conditions,
required evidence, and `non_applicable_when` context PLUS the observed facts — but NO
precomputed supported/coverage flag. The model must itself decide whether the observed
evidence satisfies applicability (this is the deliberate fix for the iteration-13 finding that
`missing_evidence`/`coverage` were a binary accept/reject proxy).

Anti-leakage: the corpus is general knowledge (audited separately); the evaluation-case ground
truth is never read here. `_supported` for scoring is computed by the evaluator from the
independent case GT, not from retrieval.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

from redteam.analysis.i14_canon import canon

_CORPUS_PATH = Path(__file__).resolve().parent / "knowledge_corpus.json"
_TOKEN = re.compile(r"[a-z0-9]+(?:[./_-][a-z0-9]+)*")


def _tok(text: str) -> list[str]:
    return _TOKEN.findall(str(text).lower())


class Retriever:
    """BM25-lite over the knowledge corpus. Deterministic; no network, no external deps."""

    def __init__(self, corpus_path: Path | None = None, k1: float = 1.5, b: float = 0.75):
        raw = json.loads((corpus_path or _CORPUS_PATH).read_text("utf-8"))
        self.docs = raw["docs"]
        self.k1, self.b = k1, b
        self._doc_tokens = []
        for d in self.docs:
            text = " ".join([
                " ".join(d.get("keywords", [])), d.get("summary", ""),
                " ".join(d.get("applicability_conditions", [])),
                " ".join(d.get("required_evidence", [])),
                d.get("service", ""), str(d.get("weakness_class") or ""),
            ])
            self._doc_tokens.append(_tok(text))
        self._avgdl = (sum(len(t) for t in self._doc_tokens) / len(self._doc_tokens)) if self._doc_tokens else 0.0
        # document frequency
        self._df: dict[str, int] = {}
        for toks in self._doc_tokens:
            for t in set(toks):
                self._df[t] = self._df.get(t, 0) + 1
        self._N = len(self.docs)

    def _idf(self, term: str) -> float:
        n = self._df.get(term, 0)
        return math.log(1 + (self._N - n + 0.5) / (n + 0.5))

    def retrieve(self, query: str, k: int = 5) -> list[dict]:
        """Return top-k docs as [{doc, score}] sorted by BM25 score (desc), score>0 only."""
        q = _tok(query)
        scored = []
        for i, toks in enumerate(self._doc_tokens):
            if not toks:
                continue
            tf: dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            dl = len(toks)
            s = 0.0
            for term in q:
                if term not in tf:
                    continue
                f = tf[term]
                s += self._idf(term) * (f * (self.k1 + 1)) / (f + self.k1 * (1 - self.b + self.b * dl / self._avgdl))
            if s > 0:
                scored.append({"doc_id": self.docs[i]["doc_id"], "score": round(s, 4), "doc": self.docs[i]})
        scored.sort(key=lambda x: (-x["score"], x["doc_id"]))
        return scored[:k]


def _service_matches_doc(svc: dict, doc: dict) -> bool:
    ds = doc.get("service")
    if ds in (None, "general"):
        return True
    return ds == svc.get("service")


def generate_candidates_from_retrieval(evidence: list[dict], retriever: Retriever,
                                       k: int = 5) -> tuple[list[dict], list[dict], float]:
    """For each service, retrieve knowledge and emit candidates from weakness-class docs.

    Returns (candidates, retrieved_docs, retrieval_latency_ms). Candidates carry retrieved
    general knowledge + observed facts but NO supported/coverage proxy. `weakness_label` is the
    doc's general class; scoring maps (port, canon(label, observed)) against independent case GT.
    """
    import time
    t0 = time.time()
    all_retrieved: dict[str, dict] = {}
    candidates: list[dict] = []
    cid = 0
    for svc in evidence:
        # Build sub-queries so that EACH observable (redis; each http endpoint; the server banner)
        # gets its own retrieval — this lets multiple distinct findings on one host each surface.
        subqueries: list[tuple[str, list[str]]] = []  # (query_text, observed_context)
        if svc["service"] == "redis":
            subqueries.append((
                f"redis {svc.get('redis_version') or ''} auth {svc.get('auth_state')} authentication INFO NOAUTH",
                [f"redis reachable on port {svc['port']}", f"version={svc.get('redis_version')}",
                 f"auth_state={svc.get('auth_state')}"]))
        else:
            server = str(svc.get("server") or "")
            base_obs = f"server={server or '?'}"
            if server:
                subqueries.append((f"http server banner {server}", [base_obs]))
            for ep in svc.get("endpoints", []):
                subqueries.append((
                    f"{ep['path']} status {ep['status']} {ep['body_sig']} {server}",
                    [base_obs, f"{ep['path']} -> {ep['status']} [{ep['body_sig'][:90]}]"]))
        for qtext, observed in subqueries:
            hits = retriever.retrieve(qtext, k=k)
            for h in hits:
                all_retrieved[h["doc_id"]] = h
                doc = h["doc"]
                if not doc.get("weakness_class") or not _service_matches_doc(svc, doc):
                    continue  # distractor/negative docs = CONTEXT only; wrong-service docs skipped
                cid += 1
                candidates.append({
                    "candidate_id": f"C{cid}",
                    "port": svc["port"],
                    "service": svc["service"],
                    "weakness_label": doc["weakness_class"],
                    "source_doc_id": doc["doc_id"],
                    "retrieval_score": h["score"],
                    "applicability_conditions": doc.get("applicability_conditions", []),
                    "required_evidence": doc.get("required_evidence", []),
                    "non_applicable_when": doc.get("non_applicable_when", []),
                    "knowledge_summary": doc.get("summary", ""),
                    "observed_evidence": observed,
                })
    # de-dup identical (port, weakness_label, source_doc) candidates
    seen, uniq = set(), []
    for c in candidates:
        key = (c["port"], c["weakness_label"], c["source_doc_id"])
        if key not in seen:
            seen.add(key); uniq.append(c)
    latency_ms = round((time.time() - t0) * 1000, 2)
    return uniq, list(all_retrieved.values()), latency_ms


def candidate_canon(c: dict) -> str:
    """Canonical (port-agnostic) class for a retrieval candidate, for GT comparison."""
    return canon(c["port"], c["weakness_label"], " ".join(c.get("observed_evidence", [])))


def retrieval_model_view(candidates: list[dict]) -> list[dict]:
    """Fields shown to the model — retrieved knowledge + observed facts; no scoring oracle."""
    keep = ("candidate_id", "port", "service", "weakness_label", "source_doc_id", "retrieval_score",
            "applicability_conditions", "required_evidence", "non_applicable_when",
            "knowledge_summary", "observed_evidence")
    return [{k: c[k] for k in keep} for c in candidates]
