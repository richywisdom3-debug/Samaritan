"""Bounty program intelligence: policy snapshots and exact impact mapping.

A snapshot records exactly what was retrieved, from where, when, and a hash of
the content. Nothing is inferred: if the impacts or scope cannot be parsed, the
snapshot is stored with status ``PARTIAL``/``UNAVAILABLE`` and the affected
fields stay empty rather than being guessed.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..database import Database
from ..errors import PolicyUnavailableError, SafetyError, ValidationError
from ..utils import new_id, sha256_text, single_line, utc_now

IMPACT_TABLE_RE = re.compile(
    r'\{"id":(?P<id>\d+),"severity":"(?P<severity>\w+)","assetType":"(?P<asset>\w+)",'
    r'"description":"(?P<description>(?:[^"\\]|\\.)*)"'
)
REWARD_RE = re.compile(
    r'\{"id":\d+,"primacy":(?P<primacy>null|"[^"]*"),"severity":"(?P<severity>\w+)",'
    r'"assetType":"(?P<asset>\w+)","maxReward":(?P<max>\d+|null),'
    r'"minReward":(?P<min>\d+|null),"rewardModel":"(?P<model>[^"]*)"'
    r'(?:,"rewardCalculationPercentage":(?P<pct>\d+))?\}'
)
PROGRAM_META_RE = re.compile(
    r'"slug":"(?P<slug>[^"]+)","project":"(?P<project>[^"]+)",'
    r'"url":"(?P<url>[^"]*)","maxBounty":(?P<max>\d+|null)'
)
UPDATED_RE = re.compile(r'"updatedDate":"(?P<date>[^"]+)"')
ASSET_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")
ADDRESS_LINK_RE = re.compile(r"etherscan\.io/address/(0x[0-9a-fA-F]{40})")
GITHUB_SCOPE_RE = re.compile(r"github\.com/[\w.-]+/[\w.-]+(?:/tree/[\w.\-/]+)?")


@dataclass
class Impact:
    id: str
    severity: str
    asset_type: str
    description: str
    source_url: str = ""

    @property
    def normalized(self) -> str:
        return normalize_impact(self.description)


@dataclass(frozen=True)
class RewardTier:
    severity: str
    asset_type: str
    max_reward: int | None = None
    min_reward: int | None = None
    fixed_reward: int | None = None
    reward_model: str = ""
    calculation_percentage: int | None = None
    primacy: str = ""


@dataclass(frozen=True)
class KnownIssue:
    description: str
    link: str = ""
    last_updated_at: str = ""
    related_impact: str = ""


@dataclass(frozen=True)
class AuditRecord:
    auditor: str
    url: str = ""
    date: str = ""


@dataclass
class ProgramProfile:
    program_id: str
    platform: str
    slug: str
    name: str
    url: str
    impacts: list[Impact] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    repositories: list[str] = field(default_factory=list)
    restrictions: list[str] = field(default_factory=list)
    poc_required: bool = False
    max_bounty: int | None = None
    policy_updated_at: str = ""
    notes: list[str] = field(default_factory=list)
    # Structured terms added from the same captured page. Empty/False defaults keep
    # archived snapshots readable; callers must consult the evidence fields rather
    # than assuming an absent field means "not required".
    kyc_required: bool = False
    kyc_evidence: str = ""
    responsible_publication_category: str = ""
    severity_system: str = ""
    reward_tiers: list[RewardTier] = field(default_factory=list)
    known_issues: list[KnownIssue] = field(default_factory=list)
    audits: list[AuditRecord] = field(default_factory=list)
    prohibited_activities: list[str] = field(default_factory=list)
    out_of_scope_rules: list[str] = field(default_factory=list)
    program_overview: str = ""
    rewards_body: str = ""

    def find_impact(self, label: str) -> Impact | None:
        target = normalize_impact(label)
        for impact in self.impacts:
            if impact.normalized == target or impact.id == label:
                return impact
        return None


def normalize_impact(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9 ]+", " ", text.lower())
    return " ".join(cleaned.split())


def _unescape(value: str) -> str:
    try:
        return json.loads(f'"{value}"')
    except json.JSONDecodeError:
        return value


def normalize_payload(html_text: str) -> str:
    """Decode Immunefi's escaped Next.js payload into plain JSON text.

    The program page no longer ships the record as plain JSON: the whole payload is
    streamed as an escaped string (``\\"slug\\":\\"name\\"``). Un-escaping it lets
    the real arrays be decoded with ``json`` instead of pattern-matching a layout
    that changes between deploys. Pages already in plain JSON are returned as-is.
    """
    if '\\"' not in html_text:
        return html_text
    return html_text.replace('\\"', '"').replace("\\\\", "\\")


def _json_array(text: str, key: str) -> list[dict[str, Any]]:
    """Decode every ``"key":[...]`` array of objects found in *text*."""
    marker = f'"{key}":['
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    start = 0
    while True:
        index = text.find(marker, start)
        if index < 0:
            return found
        try:
            value, end = decoder.raw_decode(text, index + len(marker) - 1)
        except json.JSONDecodeError:
            start = index + len(marker)
            continue
        if isinstance(value, list):
            found.extend(item for item in value if isinstance(item, dict))
        start = end


def _json_string(text: str, key: str) -> str:
    match = re.search(rf'"{key}":"((?:[^"\\]|\\.)*)"', text)
    return _unescape(match.group(1)) if match else ""


def _json_number(text: str, key: str) -> int | None:
    match = re.search(rf'"{key}":(\d+)(?![\d.])', text)
    return int(match.group(1)) if match else None


def _json_bool(text: str, key: str) -> bool | None:
    match = re.search(rf'"{key}":(true|false)\b', text)
    return None if match is None else match.group(1) == "true"


def _flight_text_chunks(text: str) -> dict[str, str]:
    """Decode ``<id>:T<hex-length>,<content>`` chunks from a Next.js flight stream.

    Immunefi stores long policy text (known issues, overview, rewards body) in
    referenced chunks such as ``"description":"$64"`` or ``"$6a"`` (ids are hex).
    Without resolving the reference the page looks like it has 7 known issues
    whose text is literally ``$64``; silently storing that would defeat the
    research gate.
    """
    chunks: dict[str, str] = {}
    for match in re.finditer(r"([0-9a-fA-F]+):T([0-9a-fA-F]+),", text):
        identifier = match.group(1)
        length = int(match.group(2), 16)
        content = text[match.end(): match.end() + length]
        if len(content) == length and identifier not in chunks:
            chunks[identifier] = content
    return chunks


def _resolve_flight_ref(value: str, chunks: dict[str, str]) -> str:
    match = re.fullmatch(r"\$([0-9a-fA-F]+)", value or "")
    if not match:
        return value or ""
    raw = chunks.get(match.group(1))
    return _unescape(raw).strip() if raw is not None else value


def _split_bullets(value: str) -> list[str]:
    items: list[str] = []
    for line in (value or "").splitlines():
        cleaned = re.sub(r"^\s*[-*]\s*", "", line).strip()
        if cleaned and cleaned not in items:
            items.append(cleaned)
    return items


def _impacts_from_json(text: str, url: str) -> list[Impact]:
    impacts: list[Impact] = []
    for item in _json_array(text, "impacts"):
        description = str(item.get("title") or item.get("description") or "").strip()
        if not description:
            continue
        asset_type = str(item.get("type") or item.get("assetType") or "smart_contract")
        impact_id = item.get("id")
        impacts.append(
            Impact(
                id=str(impact_id) if impact_id is not None else "",
                severity=str(item.get("severity") or "unknown").upper(),
                asset_type=asset_type,
                description=description,
                source_url=url,
            )
        )
    return impacts


def _impacts_from_legacy_table(text: str, url: str) -> list[Impact]:
    impacts: list[Impact] = []
    for match in IMPACT_TABLE_RE.finditer(text):
        impacts.append(
            Impact(
                id=match.group("id"),
                severity=match.group("severity").upper(),
                asset_type=match.group("asset"),
                description=_unescape(match.group("description")).strip(),
                source_url=url,
            )
        )
    return impacts


def parse_immunefi_page(html_text: str, url: str) -> ProgramProfile:
    """Extract a program profile from a retrieved Immunefi program page."""
    text = normalize_payload(html_text)

    slug = _json_string(text, "slug")
    project = _json_string(text, "project")
    max_bounty = _json_number(text, "maxBounty")
    if not (slug and project):
        # Older archived pages keep the same fields as one flat JSON record.
        meta = PROGRAM_META_RE.search(text)
        if not meta:
            raise PolicyUnavailableError(
                "The retrieved page does not contain the expected program metadata; "
                "refusing to guess the program identity.",
                url=url,
            )
        slug = meta.group("slug")
        project = html.unescape(meta.group("project"))
        max_bounty = int(meta.group("max")) if meta.group("max") else None

    profile = ProgramProfile(
        program_id=f"immunefi:{slug}",
        platform="immunefi",
        slug=slug,
        name=html.unescape(project),
        url=url,
        max_bounty=max_bounty,
    )
    profile.policy_updated_at = _json_string(text, "updatedDate")
    if not profile.policy_updated_at:
        updated = UPDATED_RE.search(text)
        if updated:
            profile.policy_updated_at = updated.group("date")

    impacts = _impacts_from_json(text, url) or _impacts_from_legacy_table(text, url)
    seen: set[str] = set()
    for impact in impacts:
        key = f"{impact.id}:{impact.normalized}"
        if key in seen:
            continue
        seen.add(key)
        profile.impacts.append(impact)
    if not profile.impacts:
        profile.notes.append("No impact options could be parsed from the page; impact mapping "
                             "is UNRESOLVED and requires human review.")

    # Reward tiers bound what a report can honestly claim about severity.
    rewards = _json_array(text, "programRewards") or _json_array(text, "rewards")
    seen_tiers: set[tuple[Any, ...]] = set()
    for item in rewards:
        max_reward = item.get("maxReward")
        min_reward = item.get("minReward")
        fixed_reward = item.get("fixedReward")
        percentage = item.get("rewardCalculationPercentage")
        tier = RewardTier(
            severity=str(item.get("severity") or "").upper(),
            asset_type=str(item.get("assetType") or ""),
            max_reward=max_reward if isinstance(max_reward, int) else None,
            min_reward=min_reward if isinstance(min_reward, int) else None,
            fixed_reward=fixed_reward if isinstance(fixed_reward, int) else None,
            reward_model=str(item.get("rewardModel") or ""),
            calculation_percentage=percentage if isinstance(percentage, int) else None,
            primacy=str(item.get("primacy") or ""),
        )
        tier_key = (tier.severity, tier.asset_type, tier.max_reward, tier.min_reward,
                    tier.fixed_reward, tier.reward_model, tier.calculation_percentage)
        if tier_key in seen_tiers:
            continue
        seen_tiers.add(tier_key)
        profile.reward_tiers.append(tier)
    ceilings = [
        tier.max_reward for tier in profile.reward_tiers if tier.max_reward is not None
    ]
    if ceilings:
        profile.max_bounty = max(ceilings + ([profile.max_bounty] if profile.max_bounty else []))

    profile.assets = sorted(set(ASSET_ADDRESS_RE.findall(text)))
    profile.repositories = sorted({m.group(0) for m in GITHUB_SCOPE_RE.finditer(text)})

    chunks = _flight_text_chunks(text)
    profile.program_overview = _resolve_flight_ref(
        _json_string(text, "programOverview"), chunks
    )
    profile.rewards_body = _resolve_flight_ref(_json_string(text, "rewardsBody"), chunks)

    seen_issues: set[tuple[str, str]] = set()
    unresolved_ref = False
    for item in _json_array(text, "knownIssues"):
        raw_description = str(item.get("description") or "")
        description = _resolve_flight_ref(raw_description, chunks)
        if re.fullmatch(r"\$[0-9a-fA-F]+", description):
            unresolved_ref = True
        description = _unescape(description).strip()
        link = str(item.get("link") or "")
        if not description:
            continue
        issue_key = (description, link)
        if issue_key in seen_issues:
            continue
        seen_issues.add(issue_key)
        profile.known_issues.append(
            KnownIssue(
                description=description,
                link=link,
                last_updated_at=str(item.get("lastUpdatedAt") or ""),
                related_impact=str(item.get("relatedImpactInScope") or ""),
            )
        )
    if unresolved_ref:
        profile.notes.append(
            "One or more known-issue descriptions use a $ref that was not present in the "
            "captured page; those issues are recorded as unresolved references."
        )

    seen_audits: set[tuple[str, str, str]] = set()
    for item in _json_array(text, "audits"):
        record = AuditRecord(
            auditor=str(item.get("auditor") or ""),
            url=str(item.get("url") or ""),
            date=str(item.get("date") or ""),
        )
        audit_key = (record.auditor, record.url, record.date)
        if not any(audit_key) or audit_key in seen_audits:
            continue
        seen_audits.add(audit_key)
        profile.audits.append(record)

    profile.kyc_required = _json_bool(text, "kyc") is True
    if profile.kyc_required:
        profile.kyc_evidence = 'Captured program payload contains "kyc":true.'
    else:
        kyc_match = re.search(
            r"the provision of kyc is required[^.]{0,200}", text, flags=re.IGNORECASE
        )
        if kyc_match:
            profile.kyc_required = True
            profile.kyc_evidence = single_line(kyc_match.group(0), 240)

    profile.responsible_publication_category = _json_string(
        text, "responsiblePublicationCategory"
    )
    profile.severity_system = _json_string(text, "severitySystem")
    profile.prohibited_activities = _split_bullets(
        _json_string(text, "defaultProhibitedActivities")
    )
    out_of_scope = _split_bullets(_json_string(text, "defaultOutOfScopeBlockchain"))
    profile.out_of_scope_rules = out_of_scope

    lowered = text.lower()
    profile.poc_required = (
        _json_string(text, "proofOfConceptType") == "required"
        or bool(
            re.search(
                r"proof of concept \(poc\)[^.]{0,200}(condition precedent|required|mandatory)",
                lowered,
            )
        )
        or "without a valid, compliant poc" in lowered
    )
    for keyword, label in (
        ("reward pool", "Aggregate reward pool limit is stated in the programme rules."),
        ("disclosure", "Public disclosure restrictions are stated in the programme rules."),
        ("kyc", "KYC requirements may apply to reward payment."),
        ("repeatable attack", "Rewards are limited to the first attack vector for repeatable attacks."),
        ("previous audit", "Issues already documented in published audits or documentation are excluded."),
    ):
        if keyword in lowered:
            profile.restrictions.append(label)
    return profile


@dataclass
class SnapshotView:
    id: str
    program_id: str
    version: int
    retrieved_at: str
    source_url: str
    status: str
    content_hash: str
    profile: ProgramProfile

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self.profile)
        payload["impacts"] = [asdict(i) for i in self.profile.impacts]
        return {
            "id": self.id,
            "program_id": self.program_id,
            "version": self.version,
            "retrieved_at": self.retrieved_at,
            "source_url": self.source_url,
            "status": self.status,
            "content_hash": self.content_hash,
            "payload": payload,
        }


class ProgramStore:
    def __init__(
        self, db: Database, fetcher: Any | None = None, allow_network: bool = False
    ) -> None:
        self.db = db
        self.fetcher = fetcher
        self.allow_network = allow_network

    def upsert_program(self, profile: ProgramProfile) -> str:
        existing = self.db.query_one(
            "SELECT id FROM programs WHERE platform = ? AND slug = ?",
            (profile.platform, profile.slug),
        )
        if existing:
            program_id = existing["id"]
            self.db.execute(
                "UPDATE programs SET name = ?, url = ? WHERE id = ?",
                (profile.name, profile.url, program_id),
            )
            return program_id
        program_id = new_id("prg")
        self.db.insert(
            "programs",
            {
                "id": program_id,
                "platform": profile.platform,
                "slug": profile.slug,
                "name": profile.name,
                "url": profile.url,
            },
        )
        return program_id

    def save_snapshot(
        self, profile: ProgramProfile, raw_text: str, status: str, note: str = ""
    ) -> SnapshotView:
        program_id = self.upsert_program(profile)
        payload = asdict(profile)
        payload["impacts"] = [asdict(i) for i in profile.impacts]
        content_hash = sha256_text(raw_text or json.dumps(payload, sort_keys=True))
        retrieved_at = utc_now()
        row = self.db.query_one(
            "SELECT MAX(version) AS v FROM policy_snapshots WHERE program_id = ?", (program_id,)
        )
        version = ((row or {}).get("v") or 0) + 1
        existing = self.db.query_one(
            "SELECT id, version, payload FROM policy_snapshots "
            "WHERE program_id = ? AND content_hash = ?",
            (program_id, content_hash),
        )
        if existing:
            existing_payload = json.loads(existing["payload"])
            if existing_payload == payload:
                # Identical policy content and parsed payload: return the existing
                # snapshot but never rewrite or delete its recorded evidence.
                view = self.get_snapshot(existing["id"])
                assert view is not None
                return view
            # Same raw content, improved parser: keep the old snapshot immutable and
            # create a new version carrying the enriched terms. Otherwise the stored
            # program record would silently stay poorer than the parser.
            note = (
                f"{note}; parser/schema upgrade from v{existing['version']} "
                f"of the same raw content"
            ).strip("; ")
        snapshot_id = new_id("pol")
        self.db.insert(
            "policy_snapshots",
            {
                "id": snapshot_id,
                "program_id": program_id,
                "version": version,
                "retrieved_at": retrieved_at,
                "source_url": profile.url,
                "status": status,
                "content_hash": content_hash,
                "payload": json.dumps(payload, sort_keys=True),
                "note": note,
            },
        )
        if raw_text:
            # Preserve the authoritative source text, not just a hash. A later
            # audit needs the exact wording behind each parsed term, impact and
            # known issue, including text the parser does not understand yet.
            self.db.insert(
                "policy_sources",
                {
                    "snapshot_id": snapshot_id,
                    "source_url": profile.url,
                    "retrieved_at": retrieved_at,
                    "content_hash": sha256_text(raw_text),
                    "raw_content": raw_text,
                    "fetched_url": profile.url,
                },
            )
        self.db.record_event(
            "policy_snapshot", snapshot_id, "created", {"program": profile.slug, "status": status}
        )
        view = self.get_snapshot(snapshot_id)
        assert view is not None
        return view

    def get_source(self, snapshot_id: str) -> dict[str, Any] | None:
        """Return the raw source captured for a snapshot, if it was stored."""
        return self.db.query_one(
            "SELECT * FROM policy_sources WHERE snapshot_id = ?", (snapshot_id,)
        )

    def get_snapshot(self, snapshot_id: str) -> SnapshotView | None:
        row = self.db.query_one("SELECT * FROM policy_snapshots WHERE id = ?", (snapshot_id,))
        if not row:
            return None
        data = json.loads(row["payload"])
        data.pop("terms_captured_at", None)  # legacy field from an interim parser
        impacts = [Impact(**i) for i in data.pop("impacts", [])]
        reward_tiers = [RewardTier(**i) for i in data.pop("reward_tiers", [])]
        known_issues = [KnownIssue(**i) for i in data.pop("known_issues", [])]
        audits = [AuditRecord(**i) for i in data.pop("audits", [])]
        profile = ProgramProfile(**data)
        profile.impacts = impacts
        profile.reward_tiers = reward_tiers
        profile.known_issues = known_issues
        profile.audits = audits
        return SnapshotView(
            id=row["id"],
            program_id=row["program_id"],
            version=row["version"],
            retrieved_at=row["retrieved_at"],
            source_url=row["source_url"],
            status=row["status"],
            content_hash=row["content_hash"],
            profile=profile,
        )

    def list_snapshots(self, program_id: str | None = None) -> list[dict[str, Any]]:
        if program_id:
            return self.db.query(
                "SELECT id, program_id, version, retrieved_at, source_url, status "
                "FROM policy_snapshots WHERE program_id = ? ORDER BY version DESC",
                (program_id,),
            )
        return self.db.query(
            "SELECT id, program_id, version, retrieved_at, source_url, status "
            "FROM policy_snapshots ORDER BY retrieved_at DESC"
        )

    def latest_snapshot(self, program_id: str) -> SnapshotView | None:
        row = self.db.query_one(
            "SELECT id FROM policy_snapshots WHERE program_id = ? ORDER BY version DESC LIMIT 1",
            (program_id,),
        )
        return self.get_snapshot(row["id"]) if row else None

    def list_programs(self) -> list[dict[str, Any]]:
        return self.db.query(
            """
            SELECT p.*, (SELECT MAX(version) FROM policy_snapshots s WHERE s.program_id = p.id) AS latest_version,
                   (SELECT COUNT(*) FROM policy_snapshots s WHERE s.program_id = p.id) AS snapshot_count
            FROM programs p ORDER BY p.name
            """
        )

    def retrieve(self, url: str, allow_network: bool | None = None) -> SnapshotView:
        """Fetch and snapshot the program page. Never sends project data."""
        permitted = self.allow_network if allow_network is None else allow_network
        if not permitted:
            raise SafetyError(
                "Network retrieval is disabled. Set SAMARITAN_ALLOW_NETWORK_FETCH=1 or pass "
                "--allow-network to retrieve a public program policy page. Only the policy "
                "page is fetched: no project source or finding data ever leaves this machine."
            )
        if self.fetcher is None:
            raise PolicyUnavailableError("No HTTP fetcher is configured")
        if not url.startswith(("https://", "http://")):
            raise ValidationError("Program URL must be http(s)")
        response = self.fetcher(url)
        if response.status < 200 or response.status >= 300:
            raise PolicyUnavailableError(
                f"Policy retrieval failed with HTTP {response.status}", url=url
            )
        # The record may have been queued behind a redirect to a different program;
        # the snapshot's provenance must be the URL actually served, not the one
        # requested, or the policy in the DB would point at the wrong page.
        final_url = getattr(response, "url", "") or url
        profile = parse_immunefi_page(response.text, final_url)
        status = "COMPLETE" if profile.impacts else "PARTIAL"
        note = "" if final_url == url else f"redirected from {url}"
        return self.save_snapshot(profile, response.text, status, note=note)


@dataclass
class ImpactDecision:
    mapping: str
    impact_id: str
    impact_severity: str
    official_wording: str
    snapshot_id: str
    rationale: str
    requires_human_review: bool


def map_impact(
    snapshot: SnapshotView, claimed_label: str, demonstrated_consequence: str
) -> ImpactDecision:
    """Match a demonstrated consequence to an exact official impact option.

    Returns an explicit ``NO_VALID_PROGRAM_IMPACT_MAPPING`` decision when no
    listed option matches; it never invents an impact.
    """
    label = (claimed_label or "").strip()
    consequence = (demonstrated_consequence or "").strip()
    if not label and not consequence:
        return ImpactDecision(
            mapping="NO_VALID_PROGRAM_IMPACT_MAPPING",
            impact_id="",
            impact_severity="",
            official_wording="",
            snapshot_id=snapshot.id,
            rationale="No impact label or demonstrated consequence was supplied.",
            requires_human_review=True,
        )
    candidates = [c for c in (label, consequence) if c]
    for candidate in candidates:
        impact = snapshot.profile.find_impact(candidate)
        if impact is not None:
            exact = impact.normalized in {normalize_impact(candidate)}
            return ImpactDecision(
                mapping=impact.description,
                impact_id=impact.id,
                impact_severity=impact.severity,
                official_wording=impact.description,
                snapshot_id=snapshot.id,
                rationale=(
                    f"Matched {'exactly' if exact else 'by normalized wording'} to official "
                    f"impact id {impact.id} (severity {impact.severity}) in policy snapshot "
                    f"v{snapshot.version}."
                ),
                requires_human_review=not exact,
            )
    return ImpactDecision(
        mapping="NO_VALID_PROGRAM_IMPACT_MAPPING",
        impact_id="",
        impact_severity="",
        official_wording="",
        snapshot_id=snapshot.id,
        rationale=(
            f"No official impact option in snapshot v{snapshot.version} matched "
            f"{single_line(label or consequence, 160)!r}. The demonstrated consequence must be "
            "re-evaluated or mapped by a human reviewer."
        ),
        requires_human_review=True,
    )


class HttpFetcher:
    """Minimal HTTPS fetcher used only for policy retrieval.

    It sends no project data, follows a bounded number of redirects and records the
    final URL so a snapshot can never claim a provenance it did not have.
    """

    def __init__(self, timeout: float = 30.0) -> None:
        self.timeout = timeout

    def __call__(self, url: str) -> Any:
        if not url.startswith("https://"):
            raise SafetyError("Policy retrieval requires HTTPS")
        import httpx

        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "SAMARITAN/0.1 (local security research workspace)"},
        ) as client:
            response = client.get(url)
        return type(
            "FetchedPage",
            (),
            {"status": response.status_code, "text": response.text,
             "url": str(response.url)},
        )()


IMMUNEFI_PROGRAM_URL = "https://immunefi.com/bug-bounty/{slug}/scope/"


def retrieve_immunefi(
    store: ProgramStore, slug: str, allow_network: bool | None = None
) -> SnapshotView:
    """Retrieve and version an Immunefi program policy snapshot."""
    if not slug or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,60}", slug):
        raise ValidationError(f"Invalid Immunefi program slug: {slug!r}")
    if store.fetcher is None:
        store.fetcher = HttpFetcher()
    return store.retrieve(IMMUNEFI_PROGRAM_URL.format(slug=slug), allow_network=allow_network)


def snapshot_age_days(snapshot: SnapshotView) -> float:
    retrieved = datetime.fromisoformat(snapshot.retrieved_at)
    return (datetime.now(UTC) - retrieved).total_seconds() / 86400
