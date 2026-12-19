"""Network Threat Monitor — defensive log analysis (stdlib only)."""
from .detectors import DetectorConfig, Incident, detect, severity_level, severity_score
from .parser import LogEvent, parse_file, parse_line, parse_lines

__all__ = ["DetectorConfig", "Incident", "LogEvent", "detect",
           "parse_file", "parse_line", "parse_lines", "severity_level", "severity_score"]
__version__ = "1.0.0"
