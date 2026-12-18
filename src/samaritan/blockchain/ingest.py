"""Repository acquisition and commit pinning.

Only public repositories are cloned, into the project's own ``data/repos``
directory. Nothing is ever pushed, and untrusted repository scripts are never
executed during acquisition.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..database import Database
from ..errors import SafetyError, ToolUnavailableError, ValidationError
from ..security.paths import resolve_within, safe_slug
from ..utils import new_id, utc_now
from ..verification.runner import run_tool, which
from .solidity import BUILD_OUTPUT_DIRS

REMOTE_URL_RE = re.compile(r"^(?:https://[\w.\-]+/[\w.\-]+/[\w.\-]+?)(?:\.git)?/?$")
ALLOWED_HOSTS = {"github.com", "gitlab.com", "codeberg.org", "bitbucket.org"}


@dataclass
class RepoIngest:
    id: str
    url: str
    local_path: str
    commit_sha: str
    commit_date: str
    commit_subject: str
    file_count: int
    sol_file_count: int
    retrieved_at: str


def validate_repo_url(url: str) -> str:
    url = url.strip()
    if not REMOTE_URL_RE.match(url):
        raise ValidationError(
            "Repository URL must be an https clone URL of the form "
            "https://host/owner/repo"
        )
    host = url.split("/")[2].lower()
    if host not in ALLOWED_HOSTS:
        raise ValidationError(f"Repository host {host!r} is not in the allowed public hosts")
    return url.rstrip("/")



def _count_files(root: Path) -> tuple[int, int]:
    """Count real files and Solidity sources under a checkout.

    Skips `.git` and dependency/build-output directories (node_modules, lib, out,
    cache, artifacts, types, build): ``rglob("*.sol")`` would count the directories
    Hardhat creates under artifacts/ as files, and node_modules would swamp the
    "source" count.
    """
    excluded = set(BUILD_OUTPUT_DIRS)
    files = 0
    sol = 0
    if not root.is_dir():
        return 0, 0
    for _dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded and not d.startswith(".")]
        for name in filenames:
            files += 1
            if name.endswith(".sol"):
                sol += 1
    return files, sol

class RepoStore:
    def __init__(self, db: Database, repos_dir: Path) -> None:
        self.db = db
        self.repos_dir = Path(repos_dir)

    def ingest(self, audit_id: str, url: str, timeout_s: int = 600) -> RepoIngest:
        url = validate_repo_url(url)
        slug = safe_slug(url.rstrip("/").split("/")[-1].removesuffix(".git"))
        target = resolve_within(self.repos_dir, slug)
        if which("git") is None:
            raise ToolUnavailableError("git is required to acquire a repository")
        if target.exists() and (target / ".git").exists():
            result = run_tool(["git", "fetch", "--quiet", "origin", "HEAD"], target, timeout_s)
            if not result.ok:
                raise SafetyError(
                    "Unable to refresh an existing clone; refusing to continue with stale "
                    f"source. git said: {result.stderr[:300]}"
                )
            head = run_tool(["git", "rev-parse", "FETCH_HEAD"], target, 60)
            checkout = run_tool(["git", "checkout", "--quiet", head.stdout.strip()], target, 120)
            if not checkout.ok:
                raise SafetyError(f"Unable to pin the fetched commit: {checkout.stderr[:300]}")
        else:
            self.repos_dir.mkdir(parents=True, exist_ok=True)
            clone = run_tool(
                ["git", "clone", "--quiet", "--depth", "1", url, str(target)], self.repos_dir, timeout_s
            )
            if not clone.ok:
                raise SafetyError(f"Clone failed: {clone.stderr[:300]}")

        info = self._describe(target)
        file_count, sol_count = _count_files(target)
        repo_id = new_id("repo")
        integrity = _(info.get("tree", ""))
        self.db.insert(
            "repositories",
            {
                "id": repo_id,
                "audit_id": audit_id,
                "url": url,
                "local_path": str(target),
                "commit_sha": info["sha"],
                "retrieved_at": utc_now(),
                "source": "git",
                "integrity": integrity,
            },
        )
        self.db.execute(
            "UPDATE audits SET repository_url = ?, commit_sha = ?, updated_at = ? WHERE id = ?",
            (url, info["sha"], utc_now(), audit_id),
        )
        self.db.record_event(
            "repository", repo_id, "ingested",
            {"url": url, "commit": info["sha"], "files": file_count, "sol": sol_count},
            audit_id=audit_id,
        )
        return RepoIngest(
            id=repo_id,
            url=url,
            local_path=str(target),
            commit_sha=info["sha"],
            commit_date=info.get("date", ""),
            commit_subject=info.get("subject", ""),
            file_count=file_count,
            sol_file_count=sol_count,
            retrieved_at=utc_now(),
        )

    def ingest_local(self, audit_id: str, path: Path) -> RepoIngest:
        """Pin an already-present local git checkout (fixtures, air-gapped use).

        No network access and no repository scripts are executed.
        """
        path = Path(path).resolve()
        if not (path / ".git").exists():
            raise ValidationError(f"Not a git checkout: {path}")
        if which("git") is None:
            raise ToolUnavailableError("git is required to pin a commit")
        info = self._describe(path)
        if not info["sha"]:
            raise SafetyError(f"Unable to resolve HEAD for {path}")
        file_count, sol_count = _count_files(path)
        repo_id = new_id("repo")
        self.db.insert(
            "repositories",
            {
                "id": repo_id,
                "audit_id": audit_id,
                "url": f"file://{path.as_posix()}",
                "local_path": str(path),
                "commit_sha": info["sha"],
                "retrieved_at": utc_now(),
                "source": "local-git",
                "integrity": _(info["tree"]),
            },
        )
        self.db.execute(
            "UPDATE audits SET repository_url = ?, commit_sha = ?, updated_at = ? WHERE id = ?",
            (f"file://{path.as_posix()}", info["sha"], utc_now(), audit_id),
        )
        self.db.record_event(
            "repository", repo_id, "ingested_local",
            {"path": str(path), "commit": info["sha"]}, audit_id=audit_id,
        )
        return RepoIngest(
            id=repo_id,
            url=f"file://{path.as_posix()}",
            local_path=str(path),
            commit_sha=info["sha"],
            commit_date=info.get("date", ""),
            commit_subject=info.get("subject", ""),
            file_count=file_count,
            sol_file_count=sol_count,
            retrieved_at=utc_now(),
        )

    @staticmethod
    def _describe(path: Path) -> dict[str, str]:
        sha = run_tool(["git", "rev-parse", "HEAD"], path, 60)
        log = run_tool(["git", "log", "-1", "--format=%cI|%s"], path, 60)
        treeline = log.stdout.strip()
        date, _, subject = treeline.partition("|")
        return {
            "sha": sha.stdout.strip(),
            "date": date,
            "subject": subject,
            "tree": sha.stdout.strip(),
        }

    def for_audit(self, audit_id: str) -> dict | None:
        return self.db.query_one(
            "SELECT * FROM repositories WHERE audit_id = ? ORDER BY retrieved_at DESC LIMIT 1",
            (audit_id,),
        )


def _(value: str) -> str:
    """Integrity marker: the pinned commit hash is the source integrity anchor."""
    return f"git-commit:{value}"
