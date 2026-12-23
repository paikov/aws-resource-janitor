import os
import sys

import pytest

REGION = "us-east-1"
AVAILABILITY_ZONE = "us-east-1a"
AMI = "ami-12345678"

# Make the source module importable in tests.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture(autouse=True)
def fake_aws_login(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
