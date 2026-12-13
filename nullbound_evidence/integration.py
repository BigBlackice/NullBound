"""Application integration for indexing completed project run artifacts."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from nullbound_scope import ScopeStore

from .models import AssetKind, IngestionResult, ParsedRecord
from .parsers import BrutepywebLogParser, ParserRegistry, SqlmapTextParser
from .pipeline import EvidencePipeline
from .store import EvidenceStore

if TYPE_CHECKING:
    from nullbound_execution.models import RunManifest


class ProjectRunIngestor:
    """Select a native parser and index one terminal project run."""

    _ARTIFACT_NAMES = {
        "subfinder": "subfinder.jsonl",
        "dnsx": "dnsx.jsonl",
        "nmap": "nmap.xml",
        "httpx": "httpx.jsonl",
        "gau": "gau.jsonl",
        "ffuf": "ffuf.json",
        "tlsx": "tlsx.jsonl",
        "nuclei": "nuclei.jsonl",
        "brutepyweb": "brutepyweb.jsonl",
    }

    def __init__(self, parsers: ParserRegistry | None = None) -> None:
        self.parsers = parsers or ParserRegistry.native()

    def __call__(self, manifest: "RunManifest") -> dict[str, int] | None:
        if manifest.project_id is None or manifest.run_path is None:
            return None
        module_key = manifest.module_bin.casefold()
        try:
            parser = (
                SqlmapTextParser(self._first_url(manifest))
                if module_key == "sqlmap" else self.parsers.get(module_key)
            )
        except KeyError:
            # Runtime-defined modules may not have an evidence parser yet. Their
            # raw artifact remains available and the scan itself is still valid.
            return None
        project_path, artifact = self._artifact_for(manifest, module_key)
        records = parser.parse(artifact, run_id=manifest.id) if artifact is not None else ()
        if module_key == "brutepyweb" and not records:
            console = self._console_log(manifest.run_path.resolve())
            if console is not None:
                artifact = console
                parser = BrutepywebLogParser(
                    self._first_url(manifest), dict(manifest.options).get("identity", ""),
                    dict(manifest.options).get("password_file", ""),
                )
                records = parser.parse(artifact, run_id=manifest.id)
        if artifact is None and module_key != "subfinder":
            return None
        findings = (
            parser.parse_findings(artifact, run_id=manifest.id)
            if artifact is not None and hasattr(parser, "parse_findings") else ()
        )
        if artifact is not None:
            relative_artifact = artifact.relative_to(project_path).as_posix()
            records = tuple(replace(record, artifact_path=relative_artifact) for record in records)
        if module_key == "subfinder":
            records = (*records, *(
                ParsedRecord(
                    AssetKind.DOMAIN, str(target["normalized"]), parser.key,
                    run_id=manifest.id,
                    metadata={"role": "seed", "target_source": manifest.target_source},
                )
                for target in manifest.targets if target.get("kind") == "domain"
            ))
        pipeline = EvidencePipeline(EvidenceStore(project_path))
        result = pipeline.ingest(
            records, findings=findings, scope=ScopeStore(project_path).load(), parser=parser.key,
            source=f"run:{manifest.id}",
        )
        return self._summary(result)

    def _artifact_for(
        self, manifest: "RunManifest", module_key: str
    ) -> tuple[Path, Path | None]:
        run_path = manifest.run_path.resolve()
        if run_path.parent.name != "runs":
            raise ValueError("project run is not stored under a project runs directory")
        project_path = run_path.parent.parent.resolve()
        artifact_root = (run_path / "artifacts").resolve()
        if module_key == "sqlmap":
            return project_path, self._console_log(run_path)
        candidates: list[Path] = []
        for record in manifest.artifacts:
            candidate = (run_path / record.path).resolve()
            if candidate != artifact_root and artifact_root not in candidate.parents:
                raise ValueError("run artifact path escapes the artifact directory")
            if not candidate.is_file():
                continue
            if candidate.name.casefold() == self._ARTIFACT_NAMES.get(module_key, ""):
                candidates.append(candidate)
        return project_path, candidates[0] if candidates else None

    @staticmethod
    def _console_log(run_path: Path) -> Path | None:
        console = (run_path / "console.log").resolve()
        if console.parent != run_path:
            raise ValueError("run console path escapes the run directory")
        return console if console.is_file() else None

    @staticmethod
    def _first_url(manifest: "RunManifest") -> str:
        for target in manifest.targets:
            if target.get("kind") == "url":
                return str(target.get("normalized") or "")
        return ""

    @staticmethod
    def _summary(result: IngestionResult) -> dict[str, int]:
        return {
            "assets_created": result.assets_created,
            "assets_matched": result.assets_matched,
            "evidence_created": result.evidence_created,
            "findings_created": result.findings_created,
            "relationships_created": result.relationships_created,
        }
