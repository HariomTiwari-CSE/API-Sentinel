"""API-Sentinel Rate Limiting & Deterministic Bot Detection Module."""

from .bot import BotDetector
from .engine import RateLimitEngine
from .limiters import (
    BoundedStateTable,
    BusinessFlowLimiter,
    SlidingWindowLimiter,
    TokenBucketLimiter,
    resolve_scope_key,
)
from .models import (
    BotDetectionConfig,
    BusinessFlowRule,
    NormalizedRecord,
    RateLimitConfig,
    RateLimitFinding,
    SlidingWindowConfig,
    TokenBucketConfig,
    default_business_flow_rules,
)

__all__ = [
    "BotDetectionConfig",
    "BotDetector",
    "BoundedStateTable",
    "BusinessFlowLimiter",
    "BusinessFlowRule",
    "NormalizedRecord",
    "RateLimitConfig",
    "RateLimitEngine",
    "RateLimitFinding",
    "SlidingWindowConfig",
    "SlidingWindowLimiter",
    "TokenBucketConfig",
    "TokenBucketLimiter",
    "default_business_flow_rules",
    "resolve_scope_key",
]
__version__ = "0.1.0"
