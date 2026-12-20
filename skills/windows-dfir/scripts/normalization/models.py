from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class SourceOutput:
    source_output_id: str
    case_id: str
    run_id: str
    case_job_id: str | None
    evidence_ids: tuple[str, ...]
    tool_id: str
    tool_version: str
    path: Path
    relative_path: str
    expected_sha256: str
    size_bytes: int
    output_kind: str
    format: str
    parser_role: str


@dataclass(frozen=True)
class ParserBinding:
    parser_id: str
    parser_version: str
    selected_outputs: tuple[SourceOutput, ...]
    parse_callable: Any
    metadata: dict[str, Any] = field(default_factory=dict)

    def parse(self, source: SourceOutput) -> Iterable[dict]:
        return self.parse_callable(source)
