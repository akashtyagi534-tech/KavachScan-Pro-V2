"""Backward & forward-compatible re-export of KavachScan Pro Max 1,000-Check Engine."""

from scanner.checks_500_registry import (
    ALL_CHECKS,
    CATALOG_500,
    CATALOG_1000,
    CATALOG_DEEP,
    CATEGORIES_16,
    CHECKS_500_BY_ID,
    CHECKS_1000_BY_ID,
    evaluate_audit_500,
    evaluate_audit_1000,
    get_catalog_500,
    get_catalog_1000,
    get_total_checks,
)

__all__ = [
    "ALL_CHECKS",
    "CATALOG_500",
    "CATALOG_1000",
    "CATALOG_DEEP",
    "CATEGORIES_16",
    "CHECKS_500_BY_ID",
    "CHECKS_1000_BY_ID",
    "evaluate_audit_500",
    "evaluate_audit_1000",
    "get_catalog_500",
    "get_catalog_1000",
    "get_total_checks",
]
