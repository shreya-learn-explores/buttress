"""Conflict detection across multiple remediation proposals for safe Fix All operations."""

from __future__ import annotations

import ntpath
import os
import posixpath
from collections import defaultdict
from pathlib import Path
from typing import Sequence

from buttress.remediation.models import FileEdit, RemediationProposal


class ConflictDetector:
    """Analyzes remediation proposals for line-range overlaps, contradictory edits, and dependencies."""

    @staticmethod
    def _lexical_normalize(file_path: str | Path) -> str:
        """Lexically normalize a file path without filesystem access."""
        raw = os.fspath(file_path)
        if not raw or not raw.strip():
            return raw
        slashed = raw.replace("\\", "/")

        # Distinguish Windows drive-rooted ("C:/...") / bare drive ("C:") and UNC ("//server/share/...")
        # from POSIX relative paths that happen to contain colons (e.g., "a:dir/../b.py").
        is_win_drive = (
            len(slashed) >= 2
            and slashed[0].isalpha()
            and slashed[1] == ":"
            and (len(slashed) == 2 or slashed[2] == "/")
        )
        is_unc = slashed.startswith("//")
        if is_win_drive or is_unc:
            drive, rest = ntpath.splitdrive(slashed)
            if not rest:
                return drive
            return f"{drive}{posixpath.normpath(rest)}"

        return posixpath.normpath(slashed)

    @staticmethod
    def normalize_path(file_path: str | Path, project_root: str | Path | None = None) -> str:
        """Normalize a file path for cross-platform conflict grouping, resolving against project_root when provided."""
        normalized = ConflictDetector._lexical_normalize(file_path)
        if not normalized or not normalized.strip() or project_root is None:
            return normalized

        root_norm = ConflictDetector._lexical_normalize(project_root)
        if not root_norm or not root_norm.strip():
            return normalized

        is_win_drive = len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":" and (len(normalized) == 2 or normalized[2] == "/")
        is_abs = normalized.startswith("/") or is_win_drive
        if not is_abs:
            return normalized

        root_clean = root_norm if root_norm == "/" else root_norm.rstrip("/")
        if normalized == root_clean:
            return "."
        prefix = "/" if root_clean == "/" else f"{root_clean}/"
        if normalized.startswith(prefix):
            return normalized[len(prefix):]
        # On Windows, compare drive letters case-insensitively when both paths use drive roots.
        if (
            is_win_drive
            and len(root_clean) >= 2
            and root_clean[0].isalpha()
            and root_clean[1] == ":"
            and normalized[0].lower() == root_clean[0].lower()
            and normalized[1:].startswith(prefix[1:])
        ):
            return normalized[len(prefix):]

        return normalized

    @staticmethod
    def _normalize_path(file_path: str | Path, project_root: str | Path | None = None) -> str:
        """Backward-compatible alias for ``normalize_path()``."""
        return ConflictDetector.normalize_path(file_path, project_root=project_root)

    @staticmethod
    def _group_proposals_by_file(
        proposals: Sequence[RemediationProposal],
        project_root: str | Path | None = None,
    ) -> dict[str, list[RemediationProposal]]:
        """Group proposals with edits by their normalized file path."""
        by_file: dict[str, list[RemediationProposal]] = defaultdict(list)
        for proposal in proposals:
            if proposal.file_path and proposal.edits:
                norm_path = ConflictDetector.normalize_path(proposal.file_path, project_root=project_root)
                by_file[norm_path].append(proposal)
        return by_file

    @staticmethod
    def detect_conflicts(
        proposals: Sequence[RemediationProposal],
        project_root: str | Path | None = None,
    ) -> list[str]:
        """Detect conflicting proposals across the same files."""
        conflicts: list[str] = []
        by_file = ConflictDetector._group_proposals_by_file(proposals, project_root=project_root)

        for file_path, file_proposals in by_file.items():
            if len(file_proposals) <= 1:
                continue

            # Check pairwise line overlaps among edits
            for i in range(len(file_proposals)):
                p1 = file_proposals[i]
                for j in range(i + 1, len(file_proposals)):
                    p2 = file_proposals[j]

                    for e1 in p1.edits:
                        for e2 in p2.edits:
                            if ConflictDetector._edits_overlap(e1, e2):
                                conflicts.append(
                                    f"Conflict in '{file_path}': proposal '{p1.rule_name}' "
                                    f"(lines {e1.start_line}-{e1.end_line}) overlaps with proposal "
                                    f"'{p2.rule_name}' (lines {e2.start_line}-{e2.end_line})"
                                )

        return conflicts

    @staticmethod
    def find_conflicting_proposals(
        proposals: Sequence[RemediationProposal],
        project_root: str | Path | None = None,
    ) -> dict[str, list[str]]:
        """Identify which proposals conflict with other proposals by proposal_id."""
        conflicts_by_id: dict[str, list[str]] = defaultdict(list)
        by_file = ConflictDetector._group_proposals_by_file(proposals, project_root=project_root)

        for file_path, file_proposals in by_file.items():
            if len(file_proposals) <= 1:
                continue

            for i in range(len(file_proposals)):
                p1 = file_proposals[i]
                for j in range(i + 1, len(file_proposals)):
                    p2 = file_proposals[j]

                    for e1 in p1.edits:
                        for e2 in p2.edits:
                            if ConflictDetector._edits_overlap(e1, e2):
                                msg1 = (
                                    f"Conflict in '{file_path}': proposal '{p1.proposal_id}' ({p1.rule_name}, lines {e1.start_line}-{e1.end_line}) "
                                    f"overlaps with proposal '{p2.proposal_id}' ({p2.rule_name}, lines {e2.start_line}-{e2.end_line})"
                                )
                                msg2 = (
                                    f"Conflict in '{file_path}': proposal '{p2.proposal_id}' ({p2.rule_name}, lines {e2.start_line}-{e2.end_line}) "
                                    f"overlaps with proposal '{p1.proposal_id}' ({p1.rule_name}, lines {e1.start_line}-{e1.end_line})"
                                )
                                conflicts_by_id[p1.proposal_id].append(msg1)
                                conflicts_by_id[p2.proposal_id].append(msg2)

        return dict(conflicts_by_id)

    @staticmethod
    def _edits_overlap(e1: FileEdit, e2: FileEdit) -> bool:
        """Check if two file edits overlap symmetrically in line/column spans [start, end)."""
        s1 = (e1.start_line, e1.start_col)
        t1 = (e1.end_line, e1.end_col)
        s2 = (e2.start_line, e2.start_col)
        t2 = (e2.end_line, e2.end_col)

        if s1 == t1 and s2 == t2:
            return s1 == s2
        if s1 == t1:
            return s2 <= s1 < t2
        if s2 == t2:
            return s1 <= s2 < t1
        return s1 < t2 and s2 < t1

    @staticmethod
    def order_file_edits(edits: Sequence[FileEdit]) -> list[FileEdit]:
        """Sort edits in reverse line/column order (bottom-up) to prevent offset drift."""
        return sorted(
            edits,
            key=lambda e: (e.start_line, e.start_col),
            reverse=True,
        )
