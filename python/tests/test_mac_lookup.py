"""
test_mac_lookup.py

Tests for MAC address OUI manufacturer lookup

Covers OUI prefix normalization across separator styles, resolution against
the built-in table, the Unknown fallback, parsing of IEEE and CSV database
files, and registration of additional entries.

Connects to:
  mac_lookup.py - functions under test
"""

from netanal import mac_lookup


class TestNormalizeOui:
    """
    Tests for normalize_oui
    """
    def test_colon_separated(self):
        assert mac_lookup.normalize_oui("a4:83:e7:11:22:33") == "A483E7"

    def test_hyphen_separated(self):
        assert mac_lookup.normalize_oui("A4-83-E7-11-22-33") == "A483E7"

    def test_bare_hex(self):
        assert mac_lookup.normalize_oui("a483e7112233") == "A483E7"

    def test_too_short_returns_none(self):
        assert mac_lookup.normalize_oui("a4:83") is None

    def test_empty_returns_none(self):
        assert mac_lookup.normalize_oui("") is None


class TestLookupManufacturer:
    """
    Tests for lookup_manufacturer
    """
    def test_known_vendor(self):
        assert mac_lookup.lookup_manufacturer("a4:83:e7:11:22:33") == "Apple, Inc."

    def test_unknown_vendor(self):
        assert mac_lookup.lookup_manufacturer("de:ad:be:ef:00:01") == mac_lookup.UNKNOWN_VENDOR

    def test_case_insensitive(self):
        assert mac_lookup.lookup_manufacturer("A4:83:E7:AA:BB:CC") == "Apple, Inc."


class TestLoadOuiFile:
    """
    Tests for load_oui_file parsing
    """
    def test_ieee_format(self, tmp_path):
        oui = tmp_path / "oui.txt"
        oui.write_text(
            "OUI/MA-L\n"
            "AA-BB-CC   (hex)\t\tExample Vendor, Inc.\n"
            "AABBCC     (base 16)\t\tExample Vendor, Inc.\n"
        )
        db = mac_lookup.load_oui_file(oui)
        assert db["AABBCC"] == "Example Vendor, Inc."

    def test_csv_format(self, tmp_path):
        oui = tmp_path / "oui.csv"
        oui.write_text("112233,Acme Networks\n445566,Beta Corp\n")
        db = mac_lookup.load_oui_file(oui)
        assert db["112233"] == "Acme Networks"
        assert db["445566"] == "Beta Corp"


class TestRegisterOuiDatabase:
    """
    Tests for register_oui_database
    """
    def test_register_extends_lookup(self):
        mac_lookup.register_oui_database({"AABBCC": "Registered Vendor"})
        try:
            assert mac_lookup.lookup_manufacturer("aa:bb:cc:00:00:00") == "Registered Vendor"
        finally:
            # restore default database to avoid cross-test contamination
            mac_lookup.register_oui_database(mac_lookup._BUILTIN_OUI, replace=True)

    def test_replace_discards_builtin(self):
        mac_lookup.register_oui_database({"010203": "Only Vendor"}, replace=True)
        try:
            assert mac_lookup.lookup_manufacturer("01:02:03:00:00:00") == "Only Vendor"
            assert mac_lookup.lookup_manufacturer("a4:83:e7:00:00:00") == mac_lookup.UNKNOWN_VENDOR
        finally:
            mac_lookup.register_oui_database(mac_lookup._BUILTIN_OUI, replace=True)
