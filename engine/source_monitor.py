"""Privacy-conscious per-source scraping health summaries with run history."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from urllib.parse import urlsplit


def classify_source_status(config_count: int, attempts=None) -> str:
    """Classify a completed source fetch without hiding total transport failures."""
    if config_count > 0:
        return "ok"
    statuses = [
        item.get("status")
        for item in (attempts or [])
        if isinstance(item, dict) and item.get("status") in {"ok", "empty", "error"}
    ]
    if statuses and all(status == "error" for status in statuses):
        return "error"
    return "empty"


def classify_failure_category(status: str, attempts=None) -> str:
    """Classify failures using safe exception classes and HTTP status codes only."""
    if status == "ok":
        return "healthy"
    items = [item for item in (attempts or []) if isinstance(item, dict) and item.get("status") == "error"]
    # Preserve transport/HTTP diagnostics when one fetch method fails and
    # another returns an empty response. A fallback empty result must not
    # erase a concrete failure from the same source.
    if not items and status == "empty":
        return "no_usable_configs"
    codes = [item.get("error_code") for item in items if isinstance(item.get("error_code"), int)]
    types = {str(item.get("error_type") or "") for item in items}
    validation_reasons = {str(item.get("failure_reason") or "") for item in items}
    if validation_reasons & {"dns_resolution_failed", "dns_no_addresses"}:
        return "dns_resolution_failed"
    if validation_reasons & {"non_public_ip", "blocked_hostname"}:
        return "blocked_non_public_address"
    if 429 in codes:
        return "rate_limited"
    if 403 in codes:
        return "http_403"
    if 404 in codes:
        return "http_404"
    if any(500 <= code <= 599 for code in codes):
        return "http_5xx"
    if "TimeoutError" in types or "socket.timeout" in types:
        return "timeout"
    if "URLError" in types or "ConnectionError" in types or "gaierror" in types:
        return "network_or_dns"
    if "ValueError" in types:
        return "invalid_or_unsupported_source"
    return "request_or_parser_error"


def build_source_record(url: str, status: str, config_count: int = 0, error=None, attempts=None, elapsed_seconds: float | None = None) -> dict:
    # Never persist source paths, query strings, credentials, or subscription tokens.
    normalized = (url or "").strip()
    host = ""
    try:
        host = (urlsplit(normalized).hostname or "").lower()
    except ValueError:
        pass
    source_id = hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return {
        "source_id": source_id,
        "host": host[:253],
        "status": status if status in {"ok", "empty", "error"} else "error",
        "configs": max(0, int(config_count or 0)),
        "elapsed_seconds": round(max(0.0, float(elapsed_seconds or 0.0)), 4),
        "error_type": type(error).__name__ if error is not None else None,
        "failure_category": classify_failure_category(status, attempts),
        "attempts": [
            {
                "stage": str(item.get("stage", "unknown"))[:32],
                "status": item.get("status") if item.get("status") in {"ok", "empty", "error"} else "error",
                "configs": max(0, int(item.get("configs", 0) or 0)),
                "error_type": str(item.get("error_type"))[:80] if item.get("error_type") else None,
                "error_code": item.get("error_code") if isinstance(item.get("error_code"), int) else None,
                "failure_reason": item.get("failure_reason") if item.get("failure_reason") in {
                    "invalid_url_type", "empty_or_whitespace_url", "unsupported_scheme",
                    "embedded_credentials", "missing_hostname", "malformed_url",
                    "blocked_hostname", "dns_resolution_failed", "dns_no_addresses",
                    "malformed_dns_result", "non_public_ip",
                } else None,
            }
            for item in (attempts or []) if isinstance(item, dict)
        ],
    }


def recommend_host_action(failure_categories: dict[str, int]) -> str:
    """Return a conservative, diagnostic-only next step for a host."""
    failures = {
        str(category): int(count)
        for category, count in (failure_categories or {}).items()
        if category != "healthy" and isinstance(count, int) and count > 0
    }
    if not failures:
        return "Проблем не выявлено."
    category = max(failures, key=lambda name: (failures[name], name))
    recommendations = {
        "dns_resolution_failed": "Проверить DNS и доступность домена; не менять адреса и не отключать источники автоматически.",
        "http_404": "Проверить конкретные URL и пути: ресурс не найден. Остальные источники этого хоста не отключать.",
        "http_5xx": "Проверить состояние сервера-источника и повторить проверку позже; не менять конфигурации автоматически.",
        "http_403": "Проверить доступ и ограничения сервера; не обходить защиту автоматически.",
        "rate_limited": "Снизить частоту повторных запросов и проверить позже; не отключать источник.",
        "timeout": "Проверить задержку и доступность сервера; повторить в следующем цикле.",
        "network_or_dns": "Проверить сетевую доступность и DNS; сохранить источник до повторной проверки.",
        "no_usable_configs": "Проверить содержимое и формат ответа: запрос завершился, но полезные конфигурации не найдены.",
        "invalid_or_unsupported_source": "Проверить формат и поддерживаемый тип источника.",
        "blocked_non_public_address": "Адрес отклонён политикой безопасности; не ослаблять SSRF-защиту и не обходить проверку.",
        "request_or_parser_error": "Проверить формат ответа и детали ошибки запроса; не отключать источник автоматически.",
    }
    return recommendations.get(category, "Проверить отдельные источники этого хоста; автоматическое отключение запрещено.")


def build_source_report(records: list[dict], previous_report: dict | None = None) -> dict:
    generated_at = datetime.now(timezone.utc).isoformat()
    previous_sources = {
        item.get("source_id"): item
        for item in (previous_report or {}).get("sources", [])
        if isinstance(item, dict) and item.get("source_id")
    }
    previous_generated_at = (previous_report or {}).get("generated_at")
    sources = []

    for original in records:
        item = dict(original)
        previous = previous_sources.get(item.get("source_id"), {})
        status = item.get("status")
        previous_status = previous.get("status")

        item["runs_seen"] = max(0, int(previous.get("runs_seen", 0) or 0)) + 1
        item["previous_status"] = previous_status
        item["consecutive_empty_runs"] = (
            max(0, int(previous.get("consecutive_empty_runs", 0) or 0)) + 1
            if status == "empty" and previous_status == "empty"
            else (1 if status == "empty" else 0)
        )
        item["consecutive_error_runs"] = (
            max(0, int(previous.get("consecutive_error_runs", 0) or 0)) + 1
            if status == "error" and previous_status == "error"
            else (1 if status == "error" else 0)
        )

        if status == "ok":
            item["last_success_configs"] = item.get("configs", 0)
            item["last_success_at"] = generated_at
        else:
            item["last_success_configs"] = previous.get("last_success_configs")
            item["last_success_at"] = previous.get("last_success_at")
            if previous_status == "ok" and not item["last_success_at"]:
                item["last_success_at"] = previous_generated_at

        sources.append(item)

    sources.sort(key=lambda item: (item.get("host", ""), item.get("source_id", "")))

    # Aggregate by hostname for diagnosis only. Individual URLs remain distinct:
    # several feeds may legitimately share one host and must not be disabled together.
    host_groups: dict[str, list[dict]] = {}
    for item in sources:
        host = str(item.get("host") or "").lower() or "(unknown)"
        host_groups.setdefault(host, []).append(item)

    hosts = []
    for host, items in sorted(host_groups.items()):
        failure_categories = {
            category: sum(1 for item in items if item.get("failure_category") == category)
            for category in sorted({str(item.get("failure_category") or "unknown") for item in items})
        }
        hosts.append({
            "host": host,
            "sources": len(items),
            "ok": sum(1 for item in items if item.get("status") == "ok"),
            "empty": sum(1 for item in items if item.get("status") == "empty"),
            "error": sum(1 for item in items if item.get("status") == "error"),
            "repeated_empty": sum(1 for item in items if item.get("consecutive_empty_runs", 0) >= 2),
            "repeated_errors": sum(1 for item in items if item.get("consecutive_error_runs", 0) >= 2),
            "failure_categories": failure_categories,
            "recommended_action": recommend_host_action(failure_categories),
        })

    repeated_error_sources = [
        item for item in sources
        if item.get("status") == "error" and item.get("consecutive_error_runs", 0) >= 2
    ]
    repeated_empty_sources = [
        item for item in sources
        if item.get("status") == "empty" and item.get("consecutive_empty_runs", 0) >= 2
    ]
    attention = []
    for item in repeated_error_sources:
        attention.append({
            "source_id": item.get("source_id"),
            "host": item.get("host"),
            "status": "repeated_error",
            "failure_category": item.get("failure_category", "unknown"),
            "streak": item.get("consecutive_error_runs", 0),
            "last_success_at": item.get("last_success_at"),
            "recommendation": "Проверить доступность и HTTP-ошибки; источник не отключать автоматически.",
        })
    for item in repeated_empty_sources:
        attention.append({
            "source_id": item.get("source_id"),
            "host": item.get("host"),
            "status": "repeated_empty",
            "failure_category": item.get("failure_category", "unknown"),
            "streak": item.get("consecutive_empty_runs", 0),
            "last_success_at": item.get("last_success_at"),
            "recommendation": "Проверить формат и содержимое ответа; пустой ответ не считать сетевой ошибкой.",
        })
    attention.sort(key=lambda item: (
        0 if item["status"] == "repeated_error" else 1,
        -item["streak"],
        item.get("host") or "",
    ))

    return {
        "schema_version": 7,
        "generated_at": generated_at,
        "summary": {
            "total": len(sources),
            "ok": sum(1 for item in sources if item.get("status") == "ok"),
            "empty": sum(1 for item in sources if item.get("status") == "empty"),
            "error": sum(1 for item in sources if item.get("status") == "error"),
            "repeated_empty": len(repeated_empty_sources),
            "repeated_errors": len(repeated_error_sources),
            "attention_sources": len(attention),
            "unique_hosts": len(host_groups),
            "hosts_with_repeated_errors": sum(1 for item in hosts if item["repeated_errors"] > 0),
            "failure_categories": {category: sum(1 for item in sources if item.get("failure_category") == category) for category in sorted({item.get("failure_category", "unknown") for item in sources})},
        },
        "attention": attention,
        "hosts": hosts,
        "sources": sources,
        "notes": [
            "Only source host and a one-way source identifier are stored; URL paths, query strings, credentials, and tokens are omitted.",
            "An empty result means no usable configs were returned. Some internal fetch/parse failures are handled by scraper fallbacks and may also appear as empty.",
            "Streaks count consecutive pipeline runs in which the source was included. This is diagnostic only and never disables or deprioritizes a source.",
        ],
    }
