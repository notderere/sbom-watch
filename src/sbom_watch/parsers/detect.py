"""SBOM format auto-detection and parser dispatch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from sbom_watch.models import SBOMDocument
from sbom_watch.parsers.cyclonedx import parse_cyclonedx_dict
from sbom_watch.parsers.spdx import parse_spdx_dict


def parse_sbom(source: str | Path) -> SBOMDocument:
    """Parse an SBOM file, detecting its format from the document itself."""
    return parse_sbom_str(Path(source).read_text(encoding="utf-8"))


def parse_sbom_str(content: str) -> SBOMDocument:
    try:
        data: Any = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed SBOM document: invalid JSON ({exc})") from exc

    if isinstance(data, dict):
        data_dict = cast("dict[str, Any]", data)
        if data_dict.get("bomFormat") == "CycloneDX":
            return parse_cyclonedx_dict(data_dict)
        if "spdxVersion" in data_dict:
            return parse_spdx_dict(data_dict)

    raise ValueError(
        "Unrecognized SBOM format: expected CycloneDX JSON "
        "(bomFormat == 'CycloneDX') or SPDX JSON (spdxVersion)"
    )
