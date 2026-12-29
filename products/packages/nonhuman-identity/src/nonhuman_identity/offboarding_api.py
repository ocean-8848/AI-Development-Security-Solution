"""What other tools may use of the offboarding. Apart from api.py, because it needs many more tools than an identity does."""
from .offboarding import change_role, deactivate, unseen

__all__ = ["change_role", "deactivate", "unseen"]
