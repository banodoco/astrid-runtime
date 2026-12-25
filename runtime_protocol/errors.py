class RuntimeErrorBase(Exception):
    code = "runtime_error"
    status = 400

    def __init__(self, message: str, *, details=None):
        super().__init__(message)
        self.message = message
        self.details = details

    def as_dict(self):
        result = {"code": self.code, "message": self.message}
        if self.details is not None:
            result["details"] = self.details
        return result


class AuthorizationError(RuntimeErrorBase):
    code = "unauthorized"
    status = 401


class ConflictError(RuntimeErrorBase):
    code = "conflict"
    status = 409


class VerificationReceiptMissingError(ConflictError):
    code = "verification_receipt_missing"


class CandidateNotVerifiedError(ConflictError):
    code = "candidate_not_verified"


class VerificationDigestMismatchError(ConflictError):
    code = "verification_digest_mismatch"


class ValidationError(RuntimeErrorBase):
    code = "validation_error"
    status = 422


class ForbiddenError(RuntimeErrorBase):
    code = "forbidden"
    status = 403


class CapabilityUnavailableError(ConflictError):
    """Admission failed because the registered capability is not ready."""

    # Keep Astrid's frozen SDK taxonomy.  The capability-specific reason and
    # next action are carried in bounded details, not a new machine code.
    code = "unavailable"


class NotFoundError(RuntimeErrorBase):
    code = "not_found"
    status = 404


class RetiredRouteError(RuntimeErrorBase):
    """A public compatibility route removed by the canonical timeline cutover."""

    code = "retired_route"
    status = 410


class OwnerBusyError(ConflictError):
    code = "owner_busy"


class RealmAdmissionError(ConflictError):
    """An existing realm failed the bounded, read-only startup gate."""

    code = "realm_admission_failed"


class IntegrityDeadlineExceeded(TimeoutError):
    """Internal signal from an expired integrity budget, not a storage timeout."""


class LeaseError(ConflictError):
    code = "lease_fenced"


class ProtocolError(RuntimeErrorBase):
    code = "protocol_error"
    status = 400


class HeadBusyError(ProtocolError):
    """Inputs moved while a request verified them. Nothing was accepted; retry.

    Answered as the contract's ``head_busy`` refusal (409, ``details.status``
    ``refused``), which clients retry, not as a permanent 400.
    """
    code = "conflict"
    status = 409

    def __init__(self, message: str):
        super().__init__(message, details={"status": "refused", "reason": "head_busy",
                                           "base": None, "current": None, "conflicts": []})


class BodyTooLargeError(ProtocolError):
    """A request body over its byte limit, refused before anything is read.

    Nothing was applied. The JSON server answers it as ``413 payload_too_large``
    with ``details.limit_bytes`` (and ``details.size_bytes`` when the declared
    length is known) so clients can report a definite, non-retryable refusal;
    the browser door answers it as a bare 413.
    """
    code = "payload_too_large"
    status = 413

    def __init__(self, message: str, *, limit=None, size=None):
        details = {}
        if limit is not None:
            details["limit_bytes"] = limit
        if size is not None:
            details["size_bytes"] = size
        super().__init__(message, details=details or None)


class InvalidRequestError(RuntimeErrorBase):
    """A syntactically valid request with an invalid JSON shape."""

    code = "invalid_request"
    status = 400
