from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255, description="Dominio pubblico da analizzare")
    allow_demo_fallback: bool = Field(
        default=True,
        description="Se true, usa dati demo solo se il dominio è un preset noto e la rete/fonte esterna fallisce",
    )


class DnsRecords(BaseModel):
    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    spf: str | None = None
    dmarc: str | None = None
    errors: list[str] = Field(default_factory=list)


class CtResult(BaseModel):
    subdomains: list[str] = Field(default_factory=list)
    total_found: int = 0
    truncated: bool = False
    source_status: Literal["ok", "timeout", "error", "demo"] = "ok"
    note: str | None = None


class SecurityHeaderCheck(BaseModel):
    name: str
    present: bool
    value: str | None = None
    recommendation: str


class HeadersResult(BaseModel):
    final_url: str | None = None
    status_code: int | None = None
    checks: list[SecurityHeaderCheck] = Field(default_factory=list)
    source_status: Literal["ok", "timeout", "error", "demo"] = "ok"
    note: str | None = None


class ScoreRuleItem(BaseModel):
    rule_id: str
    label: str
    points: int
    max_points: int
    passed: bool
    detail: str


class ScoreBreakdown(BaseModel):
    score: int = Field(..., ge=0, le=100)
    grade: Literal["A", "B", "C", "D", "E"]
    summary: str
    items: list[ScoreRuleItem] = Field(default_factory=list)


class ScanResult(BaseModel):
    domain: str
    scanned_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    mode: Literal["live", "demo", "partial"] = "live"
    passive_only: bool = True
    dns: DnsRecords
    ct: CtResult
    headers: HeadersResult
    score: ScoreBreakdown
    warnings: list[str] = Field(default_factory=list)


class ExportRequest(BaseModel):
    format: Literal["json", "markdown", "html"] = "markdown"
    result: ScanResult
