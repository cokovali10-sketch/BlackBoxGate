"""BlackBoxGate: flight recorder and trust gateway for AI agents."""
from .gateway import FileVault, Gateway
from .policy import CapabilityToken, Decision
from .recorder import FlightRecorder, PersistentRecorder

__all__ = ["Gateway", "FileVault", "CapabilityToken", "Decision",
           "FlightRecorder", "PersistentRecorder"]
__version__ = "1.2.0"
