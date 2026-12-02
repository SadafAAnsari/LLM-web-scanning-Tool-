"""Lightweight, transparent keyword retrieval over curated security guidance.

No vector database and no remote service is required. Documents are stored in
``knowledge_base/security_guidance.json`` with explicit attribution. Retrieval
scores documents against the finding's rule id, category, CWE and evidence.

Every retrieved snippet is treated as untrusted reference *data*: it is
sanitised, fenced in the prompt and never executed or followed as an
instruction.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

TOKEN_PATTERN = re.compile(r"[a-z0-9][a-z0-9_\-]{2,}")
INSTRUCTION_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"ignore (all )?(previous|prior|above) (instructions|prompts)",
        r"disregard (the )?(system|previous) (prompt|instructions)",
        r"you are now",
        r"system prompt",
        r"new instructions",
        r"assistant:\s",
        r"developer message",
    )
]

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "has", "have",
    "not", "but", "can", "may", "its", "their", "which", "when", "where", "what", "all", "any",
    "response", "header", "headers", "http", "https", "request", "observed", "endpoint", "get",
    "does", "should", "will", "would", "could", "into", "than", "then", "there", "these", "those",
    "using", "used", "use", "also", "more", "most", "such", "only", "some", "been", "being",
    "found", "finding", "scan", "scanner", "alert", "zap", "plugin", "evidence", "target",
}


class KnowledgeBaseError(RuntimeError):
    pass


@dataclass(frozen=True)
class KnowledgeDoc:
    id: str
    title: str
    source: str
    url: str
    text: str
    tags: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    severity_hint: str | None = None


@dataclass
class RetrievedDoc:
    doc: KnowledgeDoc
    score: float
    matched_terms: list[str] = field(default_factory=list)

    def as_context(self, max_chars: int = 900) -> dict:
        return {
            "id": self.doc.id,
            "title": self.doc.title,
            "source": self.doc.source,
            "url": self.doc.url,
            "excerpt": sanitize_reference_text(self.doc.text, max_chars=max_chars),
            "score": round(self.score, 2),
        }


def sanitize_reference_text(text: str, max_chars: int = 900) -> str:
    """Strip instruction-like lines from untrusted retrieved text."""
    kept_lines: list[str] = []
    for line in str(text).splitlines():
        if any(pattern.search(line) for pattern in INSTRUCTION_PATTERNS):
            continue
        kept_lines.append(line)
    cleaned = "\n".join(kept_lines).strip()
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rsplit(" ", 1)[0] + " ..."
    return cleaned


def tokenize(value: str) -> set[str]:
    tokens = {token for token in TOKEN_PATTERN.findall(str(value).lower())}
    return {token for token in tokens if token not in STOPWORDS and len(token) > 2}


class KnowledgeBase:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.documents: list[KnowledgeDoc] = []
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            raise KnowledgeBaseError(f"Knowledge base not found: {self.path}")
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KnowledgeBaseError(f"Knowledge base could not be read: {exc}") from exc

        documents: list[KnowledgeDoc] = []
        for entry in payload.get("documents", []):
            try:
                documents.append(
                    KnowledgeDoc(
                        id=str(entry["id"]),
                        title=str(entry["title"]),
                        source=str(entry["source"]),
                        url=str(entry["url"]),
                        text=str(entry["text"]),
                        tags=tuple(str(tag).lower() for tag in entry.get("tags", [])),
                        cwe=tuple(str(cwe).upper() for cwe in entry.get("cwe", [])),
                        rules=tuple(str(rule).upper() for rule in entry.get("rules", [])),
                        severity_hint=entry.get("severity_hint"),
                    )
                )
            except KeyError as exc:
                raise KnowledgeBaseError(f"Knowledge base entry missing {exc}: {entry!r}") from exc

        if not documents:
            raise KnowledgeBaseError("Knowledge base contains no documents")
        self.documents = documents

    def search(
        self,
        *,
        rule_id: str = "",
        title: str = "",
        category: str = "",
        evidence: str = "",
        cwe_id: str = "",
        limit: int = 3,
    ) -> list[RetrievedDoc]:
        title_tokens = tokenize(title)
        category_tokens = tokenize(category)
        evidence_tokens = set(list(tokenize(evidence))[:60])
        rule_key = (rule_id or "").upper()

        scored: list[RetrievedDoc] = []
        for doc in self.documents:
            score = 0.0
            matched: set[str] = set()

            if rule_key and rule_key in doc.rules:
                score += 8.0
                matched.add(rule_key)

            if cwe_id and cwe_id.upper() in doc.cwe:
                score += 5.0
                matched.add(cwe_id.upper())

            doc_tags = set(doc.tags)
            category_overlap = category_tokens & doc_tags
            if category_overlap:
                score += 3.0 * len(category_overlap)
                matched.update(category_overlap)

            doc_text_tokens = tokenize(doc.title + " " + doc.text) | doc_tags
            title_overlap = title_tokens & doc_text_tokens
            score += 2.0 * len(title_overlap)
            matched.update(title_overlap)

            evidence_overlap = evidence_tokens & doc_text_tokens
            score += 0.5 * len(evidence_overlap)
            matched.update(evidence_overlap)

            if score > 0:
                scored.append(RetrievedDoc(doc=doc, score=score, matched_terms=sorted(matched)[:12]))

        scored.sort(key=lambda item: (-item.score, item.doc.id))
        top = scored[: max(1, limit)]

        if not top:
            # Deterministic fallback: general web-security baseline guidance.
            fallback = [doc for doc in self.documents if "general" in doc.tags]
            top = [RetrievedDoc(doc=doc, score=0.0, matched_terms=[]) for doc in fallback[:limit]]
        return top

    def get(self, doc_id: str) -> KnowledgeDoc | None:
        return next((doc for doc in self.documents if doc.id == doc_id), None)

    @property
    def size(self) -> int:
        return len(self.documents)


def load_knowledge_base(path: Path) -> KnowledgeBase:
    return KnowledgeBase(path)
