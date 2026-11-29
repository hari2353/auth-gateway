from auth_gateway.markings import (
    AccessDenied,
    check_access,
    has_markings,
    purpose_allowed,
)


def test_has_markings_subset():
    assert has_markings({"pii", "confidential"}, {"pii"}) is True
    assert has_markings({"pii"}, {"pii", "confidential"}) is False


def test_purpose_allowed():
    assert purpose_allowed({"analytics", "billing"}, "analytics") is True
    assert purpose_allowed({"analytics"}, "billing") is False
    assert purpose_allowed({"*"}, "anything") is True


def test_check_access_passes():
    check_access(
        granted_markings={"pii", "confidential"},
        required_markings={"pii"},
        declared_purposes={"analytics"},
        requested_purpose="analytics",
    )


def test_check_access_denies_markings():
    try:
        check_access(
            granted_markings={"pii"},
            required_markings={"pii", "confidential"},
            declared_purposes={"analytics"},
            requested_purpose="analytics",
        )
    except AccessDenied as exc:
        assert "missing markings" in str(exc)
    else:
        raise AssertionError("missing markings accepted")


def test_check_access_denies_purpose():
    try:
        check_access(
            granted_markings={"pii"},
            required_markings={"pii"},
            declared_purposes={"analytics"},
            requested_purpose="billing",
        )
    except AccessDenied as exc:
        assert "purpose not allowed" in str(exc)
    else:
        raise AssertionError("bad purpose accepted")
