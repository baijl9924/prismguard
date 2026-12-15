"""PrismGuard V4.0 Multi-Format Document & Spreadsheet Conformal Cloak Gateway."""

from __future__ import annotations

from app.cloak.file_gateway.common import (
    MAX_UPLOAD_BYTES,
    SUPPORTED_EXTENSIONS,
    DocumentCloakOutput,
    encode_cloaked_download_b64,
)
from app.cloak.file_gateway.dispatcher import process_document_cloak
from app.cloak.file_gateway.pdf_handler import (
    PdfInspectData,
    extract_pdf_text_bytes,
    inspect_pdf_document,
)

__all__ = [
    "DocumentCloakOutput",
    "MAX_UPLOAD_BYTES",
    "PdfInspectData",
    "SUPPORTED_EXTENSIONS",
    "encode_cloaked_download_b64",
    "extract_pdf_text_bytes",
    "inspect_pdf_document",
    "process_document_cloak",
]
