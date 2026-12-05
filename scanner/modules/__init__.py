# /scanner/modules/__init__.py
"""
Production-ready central registry for EthicalSecurityScanner modules.

Features:
- Explicit imports for core modules (better performance & safety).
- Dynamic imports for any new Python file in the modules folder.
- Automatic registration of all ScannerModule subclasses.
- Safe error handling and logging for failed imports.
"""

import os
import importlib
import logging
from ..base_module import ScannerModule  # Base class for all modules

logger = logging.getLogger(__name__)

# ----------------- 1️⃣ Explicit imports for core modules -----------------
try:
    from .PortScanningModule import PortScanningModule
    from .APIDiscoveryModule import APIDiscoveryModule
    from .DirectoryBruteforceModule import DirectoryBruteforceModule
    from .FingerprintModule import FingerprintModule
    from .WAFDetectionModule import WAFDetectionModule
    from .HttpsModule import HttpsModule
    from .SecurityHeadersModule import SecurityHeadersModule
    from .CookieSecurityModule import CookieSecurityModule
    from .InformationDisclosureModule import InformationDisclosureModule
    from .SSRFModule import SSRFModule
    from .LFIModule import LFIModule
    from .SSTIModule import SSTIModule
    from .XSSModuleV5 import XSSModuleV5
    from .SQLInjectionModuleV5 import SQLInjectionModuleV5
    from .AccessControlModule import AccessControlModule
    from .BusinessLogicModule import BusinessLogicModule
    from .CommandInjectionModule import CommandInjectionModule
    from .AIReconModule import AIReconModule
    from .UniversalCrawlerModule import UniversalCrawlerModule
except Exception as e:
    logger.critical(f"Critical failure importing core modules: {e}", exc_info=True)

# ----------------- 2️⃣ Module registry -----------------
MODULES = {}

# Register explicitly imported modules
for cls_name, cls_obj in list(globals().items()):
    if isinstance(cls_obj, type) and issubclass(cls_obj, ScannerModule) and cls_obj is not ScannerModule:
        MODULES[cls_name] = cls_obj

# ----------------- 3️⃣ Dynamic import for new modules -----------------
current_dir = os.path.dirname(__file__)
for filename in os.listdir(current_dir):
    if filename.endswith(".py") and filename != "__init__.py":
        module_name = filename[:-3]
        if module_name not in globals():
            try:
                mod = importlib.import_module(f".{module_name}", package=__name__)
                # Register all ScannerModule subclasses in the file
                for attr_name in dir(mod):
                    attr = getattr(mod, attr_name)
                    if isinstance(attr, type) and issubclass(attr, ScannerModule) and attr_name not in MODULES:
                        MODULES[attr_name] = attr
                        logger.info(f"Module dynamically loaded: {attr_name}")
            except Exception as e:
                logger.warning(f"Failed to dynamically import module {module_name}: {e}")

# Expose modules as globals for easier import elsewhere
globals().update(MODULES)
__all__ = list(MODULES.keys())
