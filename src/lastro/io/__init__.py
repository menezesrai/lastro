"""Defensive ingestion adapters, pure normalizers, and auditable result exporters."""

from lastro.io.config_loader import (
    MAX_CONFIG_BYTES,
    RunFileConfig,
    SideFileConfig,
    load_run_config,
)
from lastro.io.csv_exporter import CSV_EXPORT_COLUMNS, CsvExportOptions, CsvResultExporter
from lastro.io.csv_loader import CsvColumnMapping, CsvLoadOptions, CsvRecordLoader
from lastro.io.decisions_loader import MAX_DECISIONS_BYTES, load_manual_decisions
from lastro.io.html_exporter import (
    HtmlExportOptions,
    HtmlResultExporter,
    format_amount_equation,
    format_minor_currency,
)
from lastro.io.inspector import (
    DEFAULT_MAX_SAMPLE_BYTES,
    DEFAULT_SAMPLE_ROWS,
    DetectedFormat,
    SourceInspection,
    SuggestedColumnMapping,
    inspect_source,
)
from lastro.io.json_exporter import JsonResultExporter
from lastro.io.normalizer import (
    DateFormatMode,
    DecimalConvention,
    DefaultRecordNormalizer,
    build_canonical_content_key,
    build_raw_fingerprint,
    build_record_id,
    default_decimal_places,
    normalize_description,
    normalize_optional_identifier,
    parse_date,
    parse_money,
    resolve_timezone,
)
from lastro.io.ofx_loader import OfxLoadOptions, OfxRecordLoader
from lastro.io.xlsx_loader import MAX_XLSX_ENTRIES, XlsxLoadOptions, XlsxRecordLoader

__all__ = [
    "CSV_EXPORT_COLUMNS",
    "DEFAULT_MAX_SAMPLE_BYTES",
    "DEFAULT_SAMPLE_ROWS",
    "MAX_CONFIG_BYTES",
    "MAX_DECISIONS_BYTES",
    "MAX_XLSX_ENTRIES",
    "CsvColumnMapping",
    "CsvExportOptions",
    "CsvLoadOptions",
    "CsvRecordLoader",
    "CsvResultExporter",
    "DateFormatMode",
    "DecimalConvention",
    "DefaultRecordNormalizer",
    "DetectedFormat",
    "HtmlExportOptions",
    "HtmlResultExporter",
    "JsonResultExporter",
    "OfxLoadOptions",
    "OfxRecordLoader",
    "RunFileConfig",
    "SideFileConfig",
    "SourceInspection",
    "SuggestedColumnMapping",
    "XlsxLoadOptions",
    "XlsxRecordLoader",
    "build_canonical_content_key",
    "build_raw_fingerprint",
    "build_record_id",
    "default_decimal_places",
    "format_amount_equation",
    "format_minor_currency",
    "inspect_source",
    "load_manual_decisions",
    "load_run_config",
    "normalize_description",
    "normalize_optional_identifier",
    "parse_date",
    "parse_money",
    "resolve_timezone",
]
