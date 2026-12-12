"""M&K Nexus Cloud — Enterprise Log Telemetry Analyzer & Root-Cause Aggregator.

Backward-compatible drop-in replacement for intelligent_log_analyzer.py:
- Preserves IntelligentLogAnalyzer.calculate_threat_score(severity, message)
- Preserves IntelligentLogAnalyzer.parse_log_line(line)
- Preserves IntelligentLogAnalyzer.generate_smart_summary(logs)

Enterprise Upgrades (Synced with log_parser.py, ai_classifier.py & index.html):
- analyze_batch(raw_lines) fuses Quantum-Vault parsing (log_parser.py) with
  Hybrid AI/SRE Triage (ai_classifier.py) so every entry carries team,
  reason, fix, confidence, trace_id, and threat_score.
- Computes cluster_threat_index (0.00 - 1.00), risk posture (NOMINAL /
  ELEVATED / HIGH / CRITICAL), category_summary, and categorized_data
  directly matching the Log Hub UI in index.html.
- Enriches generate_smart_summary(logs) with affected service hotspots and
  Quantum Vault redaction counts.
"""
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Union

from ai_classifier import MIN_CONFIDENCE, classify_batch
from log_parser import CATEGORIES, parse_line, threat_score


class IntelligentLogAnalyzer:
    """Centralized telemetry intelligence engine for M&K Nexus Cloud."""

    @staticmethod
    def calculate_threat_score(severity: str, message: Optional[str]) -> float:
        """Compute normalized 0.00 - 1.00 threat score."""
        return threat_score(severity, message)

    @classmethod
    def parse_log_line(cls, line: Optional[str], redact: bool = True) -> Dict[str, Any]:
        """Parse and redact a single log line via Quantum Vault."""
        return parse_line(line, redact=redact)

    @classmethod
    def analyze_batch(
        cls,
        raw_lines: Iterable[Union[str, Dict[str, Any]]],
        use_ai: bool = True,
        redact: bool = True,
    ) -> Dict[str, Any]:
        """Parse, redact, AI-triage, and aggregate a batch of raw log lines.

        Returns a structured payload ready for log_hub.py, enterprise.py, and
        the index.html Log Hub Analyzer console.
        """
        normalized_lines: List[str] = []
        for item in raw_lines or []:
            if isinstance(item, dict):
                # Reconstruct clean line if caller passes pre-structured dict
                ts = item.get("timestamp", "")
                lvl = item.get("severity") or item.get("level") or ""
                tag = item.get("tag") or item.get("service") or ""
                msg = item.get("message") or str(item)
                prefix = f"[{ts}] [{lvl}] [{tag}] ".replace("[] ", "")
                normalized_lines.append(f"{prefix}{msg}".strip())
            else:
                text = str(item or "").strip()
                if text:
                    normalized_lines.append(text)

        parsed_entries: List[Dict[str, Any]] = [
            parse_line(line, redact=redact) for line in normalized_lines
        ]

        ai_enrichment: Dict[int, Dict[str, Any]] = (
            classify_batch(normalized_lines) if (use_ai and normalized_lines) else {}
        )

        category_summary: Dict[str, int] = {cat: 0 for cat in CATEGORIES}
        categorized_data: Dict[str, List[Dict[str, Any]]] = {cat: [] for cat in CATEGORIES}
        tag_counter: Counter = Counter()
        team_counter: Counter = Counter()
        redacted_count = 0

        for idx, entry in enumerate(parsed_entries):
            ai_info = ai_enrichment.get(idx, {})

            # Allow high-confidence AI triage to refine low-priority/OTHER rule classifications
            ai_cat = ai_info.get("category")
            ai_conf = float(ai_info.get("confidence", 0.0))
            if (
                ai_cat in CATEGORIES
                and ai_conf >= MIN_CONFIDENCE
                and entry["severity"] in ("OTHER", "INFO", "DEBUG")
            ):
                entry["severity"] = ai_cat
                entry["threat_score"] = threat_score(ai_cat, entry["message"])

            entry["team"] = ai_info.get("team") or "Application"
            entry["confidence"] = round(ai_conf, 2) if ai_conf else 0.75
            entry["reason"] = ai_info.get("reason") or "Automated rule telemetry classification."
            entry["fix"] = ai_info.get("fix") or "Inspect service logs and verify recent deployment."

            sev = entry["severity"] if entry["severity"] in CATEGORIES else "OTHER"
            category_summary[sev] += 1
            categorized_data[sev].append(entry)

            if entry.get("tag"):
                tag_counter[entry["tag"]] += 1
            if entry.get("team"):
                team_counter[entry["team"]] += 1
            if entry.get("redacted"):
                redacted_count += 1

        total = len(parsed_entries)
        if total > 0:
            max_score = max(e["threat_score"] for e in parsed_entries)
            avg_score = sum(e["threat_score"] for e in parsed_entries) / total
            # Weighted blend: 70% peak threat + 30% mean batch pressure
            cluster_threat_index = round(min(1.0, (0.70 * max_score) + (0.30 * avg_score)), 2)
        else:
            cluster_threat_index = 0.0

        if cluster_threat_index >= 0.85:
            risk_status = "CRITICAL"
        elif cluster_threat_index >= 0.65:
            risk_status = "HIGH"
        elif cluster_threat_index >= 0.35:
            risk_status = "ELEVATED"
        else:
            risk_status = "NOMINAL"

        return {
            "total_logs": total,
            "total_logs_analyzed": total,
            "cluster_threat_index": cluster_threat_index,
            "risk_status": risk_status,
            "redacted_secrets": redacted_count,
            "category_summary": category_summary,
            "categorized_data": categorized_data,
            "top_services": dict(tag_counter.most_common(5)),
            "impacted_teams": dict(team_counter.most_common(5)),
            "summary": cls.generate_smart_summary(parsed_entries),
            "logs": parsed_entries,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

    @staticmethod
    def generate_smart_summary(logs: List[Dict[str, Any]]) -> str:
        """Generate an executive SRE & SOC summary line for dashboards and alerts."""
        total = len(logs or [])
        if total == 0:
            return "AI Summary: No telemetry logs ingested in current window."

        critical = sum(1 for item in logs if item.get("severity") in ("CRITICAL", "SECURITY"))
        errors = sum(1 for item in logs if item.get("severity") == "ERROR")
        warnings = sum(1 for item in logs if item.get("severity") == "WARNING")
        redacted = sum(1 for item in logs if item.get("redacted"))

        # Identify most affected service tag among non-routine logs
        incident_tags = [
            item.get("tag")
            for item in logs
            if item.get("severity") in ("CRITICAL", "SECURITY", "ERROR") and item.get("tag")
        ]
        hotspot = Counter(incident_tags).most_common(1)
        hotspot_str = f" | Top Hotspot: {hotspot[0][0]} ({hotspot[0][1]})" if hotspot else ""
        vault_str = f" | Vault Redacted: {redacted}" if redacted else ""

        return (
            f"AI Summary: Total Parsed: {total} | Critical/Security Risks: {critical} | "
            f"Errors: {errors} | Warnings: {warnings}{hotspot_str}{vault_str}"
        )