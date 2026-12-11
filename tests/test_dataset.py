"""Checks against the real QUT-DV25 files; skipped when ``data/processed`` is absent."""

import pytest

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.data import find_data_dir

try:
    find_data_dir()
    HAVE_DATA = True
except FileNotFoundError:
    HAVE_DATA = False

pytestmark = pytest.mark.skipif(not HAVE_DATA, reason="QUT-DV25 CSVs not in data/processed")


@pytest.fixture(scope="module")
def ds():
    return load_dataset()


def test_merged_counts(ds):
    assert len(ds.feat) == 14_270
    assert ds.y.sum() == 7_127


def test_feature_set_sizes(ds):
    assert [len(ds.sets[k]) for k in ["leaky", "leak-safe", "headline"]] == [55, 53, 52]
    assert not set(ds.sets["headline"]) & {"Total_Dependency_Count", "Direct_Dependency_Count",
                                           "Indirect_Dependency_Count", "dep_count_no_self"}


def test_documented_collection_artefacts(ds):
    malicious = ds.feat[ds.y == 1]
    assert (malicious.Direct_Dependency_Count > 0).sum() == 1
    assert not ds.feat[ds.y == 0].self_listed.any()
    assert ds.masks["completed"].sum() == 3_092
