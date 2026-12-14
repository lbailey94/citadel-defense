"""citadel_shield — Negative Expected Value (-EV) Active Cyberdefense Framework."""
from __future__ import annotations

import sys
from pathlib import Path

# Add defense directory to sys.path
DEFENSE_DIR = Path(__file__).resolve().parent.parent / "defense"
if str(DEFENSE_DIR) not in sys.path:
    sys.path.insert(0, str(DEFENSE_DIR))

try:
    from canary_manager import CanaryManager
    from kekkai_ipi_sanitizer import (
        KekkaiIPISanitizer,
        UntrustedToolReply,
        authorize_tool_followup,
        sanitize_tool_reply,
        sanitize_untrusted_text,
    )
    from violet_bounty_ledger import BountyLedger
    from violet_digital_twin import ProceduralDigitalTwin
    from violet_gas_trap import GasTrapHoneypot
    from violet_live_sweeper import LiveGasSweeper
    from violet_pow_gate import PoWGate
except ImportError:
    pass

from citadel_shield.airlock_receipt import (
    emit_airlock_receipt_bundle,
    verify_airlock_receipt_bundle,
)
from citadel_shield.api import (
    CitadelService,
    LocalHMACx402Verifier,
    create_citadel_asgi_app,
    create_citadel_fastapi_app,
    create_x402_test_payment_header,
)
from citadel_shield.mcp_honeypot import (
    CORPUS_SCHEMA,
    CitadelMCPHoneypot,
    classify_probe_ttps,
    create_citadel_mcp_honeypot_asgi_app,
    format_blue_ops_rollup,
    mint_deterministic_wm1_honeytoken,
    verify_probe_corpus,
)
from citadel_shield.mcp_server import (
    CitadelMCPServer,
    create_citadel_mcp_asgi_app,
)
from citadel_shield.middleware import (
    CitadelShieldMiddleware,
    validate_host_header,
    validate_ssrf_url,
)
from citadel_shield.preflight_audit import (
    PREFLIGHT_REPORT_SCHEMA,
    async_run_mcp_preflight_audit,
    run_mcp_preflight_audit,
)

__version__ = "3.1.0"
__all__ = [
    "__version__",
    "CitadelShieldMiddleware",
    "validate_ssrf_url",
    "validate_host_header",
    "PoWGate",
    "KekkaiIPISanitizer",
    "UntrustedToolReply",
    "sanitize_untrusted_text",
    "sanitize_tool_reply",
    "authorize_tool_followup",
    "emit_airlock_receipt_bundle",
    "verify_airlock_receipt_bundle",
    "CitadelService",
    "LocalHMACx402Verifier",
    "create_citadel_asgi_app",
    "create_citadel_fastapi_app",
    "create_x402_test_payment_header",
    "CitadelMCPServer",
    "create_citadel_mcp_asgi_app",
    "CORPUS_SCHEMA",
    "CitadelMCPHoneypot",
    "create_citadel_mcp_honeypot_asgi_app",
    "classify_probe_ttps",
    "mint_deterministic_wm1_honeytoken",
    "verify_probe_corpus",
    "format_blue_ops_rollup",
    "PREFLIGHT_REPORT_SCHEMA",
    "run_mcp_preflight_audit",
    "async_run_mcp_preflight_audit",
    "ProceduralDigitalTwin",
    "CanaryManager",
    "BountyLedger",
    "GasTrapHoneypot",
    "LiveGasSweeper",
]
