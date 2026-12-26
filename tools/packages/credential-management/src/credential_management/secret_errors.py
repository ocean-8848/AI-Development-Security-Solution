"""What the vault answers when there is no value."""


class SecretError(ValueError):
    pass


class BackendError(SecretError):
    """The external vault did not give the value. The text is for the operator and never holds a token or an answer of that vault."""
