"""Exception types used across ActiveHunt."""


class ActiveHuntError(Exception):
    """Base class for all errors that should be shown to the operator."""


class ConfigurationError(ActiveHuntError):
    """Bad arguments, config file values, or missing credentials."""


class DependencyError(ActiveHuntError):
    """A required third-party package is missing or too old."""


class AuthenticationError(ActiveHuntError):
    """LDAP, SMB, or Kerberos authentication failed."""


class CollectionError(ActiveHuntError):
    """Directory collection could not be completed."""
