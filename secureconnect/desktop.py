"""Public Windows desktop entry point for SecureConnect Enterprise."""

import sys

from .enterprise_desktop import EnterpriseWindow, main

__all__ = ["EnterpriseWindow", "main"]

if __name__ == "__main__":
    sys.exit(main())
