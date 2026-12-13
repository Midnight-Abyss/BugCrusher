import pytest

from execution.sandbox_job import create_sandbox_job


def test_sandbox_job_defaults_to_no_credentials_and_no_network():
    job = create_sandbox_job(
        provider="modal-sandbox",
        tool="http-probe",
        authorized_scope="example.org",
        authorization_ref="assessment-2026-001",
        command=["python", "probe.py", "--target", "example.org"],
        authorization_confirmed=True,
    )
    assert job["credentials"] == "none"
    assert job["network_egress"] == []
    assert len(job["scope_digest"]) == 64


def test_sandbox_job_requires_explicit_authorization_and_bounds():
    with pytest.raises(PermissionError):
        create_sandbox_job(
            provider="local", tool="scanner", authorized_scope="example.org",
            authorization_ref="assessment-2026-001", command=["scan"],
        )
    with pytest.raises(ValueError):
        create_sandbox_job(
            provider="local", tool="scanner", authorized_scope="example.org",
            authorization_ref="assessment-2026-001", command=["scan"],
            authorization_confirmed=True, timeout_seconds=901,
        )
