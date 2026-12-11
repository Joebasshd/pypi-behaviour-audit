import pandas as pd

from pypi_behaviour_audit.features import dep_names, family, install_era, n_items, own_name, parse_states


def test_family_strips_versions_and_extensions():
    assert family("requests-2.31.0.tar.gz") == "requests"
    assert family("Foo_Bar-1.0-py3-none-any.whl") == "foo_bar"
    assert family("pkg123.tar.gz") == "pkg"


def test_self_listing_names_match():
    assert own_name("1337c-4.4.7.tar.gz") == "1337c"
    assert dep_names("1337c-4.4.7; Some_Pkg-1.0") == ["1337c", "some-pkg"]
    assert dep_names(float("nan")) == []


def test_parse_states_and_n_items():
    assert parse_states("{'SYN_SENT->ESTABLISHED': 2, 'ESTABLISHED->CLOSE': 1}") == (2, 3)
    assert parse_states("not a dict") == (0, 0)
    assert n_items(pd.Series(["a, b,", None, ""])).tolist() == [2, 0, 0]


def test_install_era():
    assert install_era("certifi-2024.8.30;six-1.16.0") == "early"
    assert install_era("certifi-2024.12.14") == "late"
    assert install_era("numpy-2.2.1") == "late"
    assert install_era("certifi-2024.8.30;six-1.17.0") == "mixed"
    assert install_era("requests-2.31.0") == "undated"
