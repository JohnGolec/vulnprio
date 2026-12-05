"""Data models shared across the pipeline."""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Ecosystem(StrEnum):
    """Package ecosystems, spelled exactly as OSV.dev expects them."""

    PYPI = "PyPI"
    NPM = "npm"
    MAVEN = "Maven"
    GO = "Go"


class Component(BaseModel):
    """One package at one version, normalized for an OSV lookup.

    ``name`` is the OSV package name: ``group:artifact`` for Maven,
    ``@scope/name`` for scoped npm packages, the module path for Go and the
    PEP 503 normalized name for PyPI.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=512)
    version: str = Field(min_length=1, max_length=256)
    ecosystem: Ecosystem
    purl: str = Field(min_length=1, max_length=2048)

    @property
    def key(self) -> tuple[str, str, str]:
        """Identity used for deduplication and stable sorting."""
        return (self.ecosystem.value, self.name, self.version)


class SourceStatus(BaseModel):
    """Whether a data source could be used in this run, and how fresh its data is."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    available: bool
    # Oldest data used: the fetch time, or the time a cached response was stored.
    as_of: datetime | None = None
    # The source's own version label, e.g. the KEV catalogVersion or the EPSS score date.
    version: str = ""
    detail: str = ""


class Severity(BaseModel):
    """One OSV severity entry, e.g. type CVSS_V3 with a vector string."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: str
    score: str


class Advisory(BaseModel):
    """One vulnerability, merged across the OSV records that describe it (GHSA, PYSEC, GO...)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str  # the primary OSV id
    aliases: tuple[str, ...] = ()  # every other id for this vulnerability, sorted
    cve_id: str | None = None
    summary: str = ""
    details: str = ""  # third-party text: untrusted
    severity: tuple[Severity, ...] = ()
    published: str | None = None
    modified: str | None = None
    # False when OSV listed the id but its record could not be fetched.
    complete: bool = True

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"


class VulnMatch(BaseModel):
    """A component affected by an advisory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    component: Component
    advisory: Advisory
    fixed_version: str | None = None  # None: no fix available


class DataState(StrEnum):
    """Why an enrichment field has, or lacks, a value. Shown in reports."""

    PRESENT = "present"
    NOT_FOUND = "not found"  # looked up; the source has no entry for this CVE
    NO_CVE = "no CVE"  # the advisory has no CVE id, so EPSS and KEV cannot apply
    UNAVAILABLE = "unavailable"  # the source failed and nothing was cached


class EpssScore(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cve_id: str
    probability: float = Field(ge=0.0, le=1.0)  # chance of exploitation in the next 30 days
    percentile: float = Field(ge=0.0, le=1.0)
    score_date: str  # the day the score was computed, YYYY-MM-DD


class KevEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cve_id: str
    date_added: date
    due_date: date | None = None
    ransomware_use: bool  # CISA: "Known" ransomware campaign use
    name: str = ""


class CvssScore(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str  # "2.0", "3.0", "3.1" or "4.0"
    vector: str
    base_score: float = Field(ge=0.0, le=10.0)
    severity: str  # None, Low, Medium, High or Critical


class EnrichedFinding(BaseModel):
    """A vulnerability match plus everything known about its real-world risk."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    match: VulnMatch
    epss: EpssScore | None = None
    epss_state: DataState
    kev: KevEntry | None = None
    kev_state: DataState
    cvss: CvssScore | None = None  # None: no usable CVSS vector in the advisory
