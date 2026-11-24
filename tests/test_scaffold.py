"""Verify that the installed package can be discovered."""

from importlib.metadata import version


def test_installed_package_metadata():
    import quarantine_ifc

    assert version("quarantine-ifc") == "0.0.0"
    assert quarantine_ifc.__doc__
