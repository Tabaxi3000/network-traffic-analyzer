"""
netanal

Network Traffic Analyzer - capture and analyze network packets

Public package interface. Re-exports the core exception hierarchy and the
shared data models so callers can import them directly from ``netanal``
without reaching into individual submodules.

Connects to:
  exceptions.py - re-exports the NetAnalError exception hierarchy
  models.py - re-exports the packet and statistics data models
"""

__version__ = "0.1.0"

from netanal.exceptions import (
    AnalysisError,
    CaptureError,
    CapturePermissionError,
    ExportError,
    InvalidFilterError,
    NetAnalError,
    NpcapNotFoundError,
    ValidationError,
)
from netanal.models import (
    BandwidthSample,
    CaptureConfig,
    CaptureStatistics,
    ConversationStats,
    EndpointStats,
    ExportOptions,
    PacketInfo,
    Protocol,
)


__all__ = [
    "AnalysisError",
    "BandwidthSample",
    "CaptureConfig",
    "CaptureError",
    "CapturePermissionError",
    "CaptureStatistics",
    "ConversationStats",
    "EndpointStats",
    "ExportError",
    "ExportOptions",
    "InvalidFilterError",
    "NetAnalError",
    "NpcapNotFoundError",
    "PacketInfo",
    "Protocol",
    "ValidationError",
    "__version__",
]
