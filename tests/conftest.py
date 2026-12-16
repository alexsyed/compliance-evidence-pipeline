import datetime as dt
import json
from pathlib import Path

import pytest

from evidence.plan import Plan
from evidence.service import Policies

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
TODAY = dt.date(2026, 12, 1)


@pytest.fixture(scope="session")
def policies():
    return Policies.load(ROOT / "policies")


@pytest.fixture
def prod_doc():
    return json.loads((FIX / "plan_prod.json").read_text())


@pytest.fixture
def prod(prod_doc):
    return Plan.load(prod_doc)


@pytest.fixture
def bad():
    return Plan.load(FIX / "plan_noncompliant.json")


@pytest.fixture
def drifted():
    return Plan.load(FIX / "plan_drift.json")


def change(doc, address):
    return next(r for r in doc["resource_changes"] if r["address"] == address)["change"]
