"""Shared result types. Every eye returns a Result; CLI and API both render it."""
from dataclasses import dataclass, field, asdict

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

@dataclass
class Finding:
    severity: str          # info | low | medium | high
    title: str
    detail: str = ""
    points: int = 0        # contribution to the risk score

@dataclass
class Result:
    eye: str
    summary: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    data: dict = field(default_factory=dict)
    score: int = 0
    verdict: str = "clean"

    def finish(self):
        self.score = min(100, sum(f.points for f in self.findings))
        self.verdict = ("likely malicious" if self.score >= 60 else
                        "suspicious" if self.score >= 30 else
                        "low risk" if self.score >= 10 else "clean")
        self.findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
        return self

    def to_dict(self):
        return asdict(self)
