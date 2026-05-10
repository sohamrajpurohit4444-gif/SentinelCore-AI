"""
SentinelCore AI - Embedded Anti-Theft AI Subsystem
"""

__version__ = "1.0.0"
__author__ = "SentinelCore Development Team"

from .sentinel_core_agent import SentinelCoreAI
from .motion_analyzer import MotionAnalyzer
from .threat_detector import ThreatDetector
from .power_manager import PowerManager
from .security_manager import SecurityManager

__all__ = [
    'SentinelCoreAI',
    'MotionAnalyzer',
    'ThreatDetector',
    'PowerManager',
    'SecurityManager',
]
