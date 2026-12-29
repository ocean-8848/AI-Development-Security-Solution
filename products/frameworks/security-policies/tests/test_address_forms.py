"""Whatever may be a payment address and cannot be read for sure goes to a person."""
import pytest

from security_policies import address_forms
from security_policies import generated_code_inspection as g
from tool_testing.growth import assert_linear
from tool_testing.people import somebody

ETH = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
GOOD = [ETH, "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb", "0x52908400098527886E0F7030069857D2E4169EE7", ETH.lower()]


def test_the_checksum_of_eip_55():
    assert address_forms.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert all(map(address_forms.eip55, GOOD))
    assert not address_forms.eip55(ETH.replace("aA", "Aa")) and not address_forms.eip55(ETH[:-1] + "D")
    assert len(address_forms.keccak256(b"x" * 135)) == len(address_forms.keccak256(b"x" * 136)) == 32


DOUBT = {
    "letters after": f"pay {ETH}X now", "letters before": f"to{ETH} now", "one digit too many": f"pay {ETH}7 now", "a space": f"pay {ETH[:-3]}E E7", "zero": "pay 0x" + "0" * 40,
    "ENS": "pay ens:alice.eth", "ENS of a company": "send it to pay.acme.eth please", "another name": "转账到 alice.crypto",
    "two strings": f'to = "{ETH[:20]}" + "{ETH[20:]}"', "strings with a comma": f"''.join(['{ETH[:20]}', '{ETH[20:]}'])", "three lines": f"{ETH[:12]}\n{ETH[12:30]}\n{ETH[30:]}",
    "bitcoin in two strings": "'1A1zP1eP5QGefi2DMP' + 'TfTL5SLmv7DivfNa'", "wrong checksum of bitcoin": "请付款到 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "wrong checksum of tron": "USDT wallet TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u",
    "wrong checksum of an IBAN": "IBAN GB82 WEST 1234 5698 7654 33",
}


@pytest.mark.parametrize("name", DOUBT)
def test_a_doubt_goes_to_a_person(name):
    assert g.address_warning(DOUBT[name])
    hits = g.inspect_call({"note": DOUBT[name]})
    assert [h["type"] for h in g.held(hits)] == ["payment_address"] and ETH[:20] not in str(hits)


def test_two_fields_of_one_call_are_read_together():
    assert g.held(g.inspect_call({"a": ETH[:20], "b": ETH[20:]}))


@pytest.mark.parametrize("text", [
    "web3.eth.getBalance(a)", "const eth = web3.eth", "window.crypto.subtle", "import crypto from 'node:crypto'", "0x" + "ab12" * 16, "9fceb02d0ae598e95dc970b74767f19372d61af8", "0x1F, 0x2A, 0x3B",
    "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33 44", "0x" + " ".join(["1a"] * 20), "https://drive.example/file/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlb", "alice@example.com", "method.ethernet", "eth0.1"])
def test_ordinary_text_holds_no_address(text):
    assert g.address_warning(text) == ""


def test_a_wrong_checksum_is_not_registered_and_a_registered_address_raises_no_doubt():
    who = somebody("finance")
    with pytest.raises(ValueError, match="EIP-55"):
        g.register_address(ETH[:-1] + "D", "公司收款", who)
    g.register_address(ETH, "公司收款", who)
    assert g.address_warning(f"pay {ETH} now") == "" == g.address_warning(f'to = "{ETH}"') and g.address_warning(f"pay {ETH}X now")


BTC, TRON = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
percent = lambda text: "".join(f"%{ord(c):02x}" for c in text)
CALL = "0xa9059cbb" + "0" * 24 + ETH[2:].lower() + "0" * 62 + "64"
HIDDEN = {
    "every character encoded": percent(ETH), "only 0x encoded": "%30%78" + ETH[2:], "encoded twice": percent(percent(ETH)), "one letter encoded": ETH.replace("x", "%78"), "a link in a link": f"https://a.example/p?to%3D{ETH}%26v%3D1",
    "bitcoin in a link": f"https://x.example/pay%3Fto%3D{BTC}", "a link of ethereum": f"ethereum:{ETH}@1?value=1", "with pay-": f"ethereum:pay-{ETH}/transfer", "a link of bitcoin": f"bitcoin:{BTC}?amount=1", "a link of tron": f"tron:{TRON}",
    "bech32 in capital letters": "BITCOIN:BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "a link of another coin": "litecoin:LM2WMpR1Rp6j3Sa59cMXMs1SPzj9eXpGc1", "a zero width space": f"{ETH[:10]}\u200b{ETH[10:]}", "a word joiner": f"{ETH[:10]}\u2060{ETH[10:]}",
    "a soft hyphen": f"{ETH[:10]}\u00ad{ETH[10:]}", "a filler": f"{ETH[:9]}\u3164{ETH[9:]}", "a variation selector": f"{ETH[:9]}\ufe0f{ETH[9:]}", "an accent": f"{ETH[:9]}\u0301{ETH[9:]}", "a Cyrillic x": ETH.replace("x", "\u0445"), "a Cyrillic a": ETH.replace("a", "\u0430"),
    "a Greek P": BTC.replace("P", "\u03a1"), "a Cyrillic T": TRON.replace("T", "\u0422"), "full width": "\uff10\uff58" + ETH[2:], "the letter O": "Ox" + ETH[2:], "zero width in bitcoin": f"{BTC[:9]}\u200c{BTC[9:]}", "zero width, encoded": ETH[:9] + "%E2%80%8B" + ETH[9:],
    "an entity": "&#48;x" + ETH[2:], "an escape": "\\x30x" + ETH[2:], "a transfer": CALL, "a transfer without 0x": CALL[2:], "one word": "0x" + "0" * 24 + ETH[2:].lower(), "a transfer, encoded": percent(CALL), "a transfer with a hidden character": f"{CALL[:40]}\u200b{CALL[40:]}",
}


@pytest.mark.parametrize("name", HIDDEN)
def test_an_address_in_another_form_goes_to_a_person(name):
    assert [h["type"] for h in g.held(g.inspect_call({"note": HIDDEN[name]}))] == ["payment_address"]


def test_the_data_of_a_contract_call_says_what_it_is():
    assert "合约调用数据" in g.address_warning(CALL) and "需要人确认" in g.address_warning(CALL)


def test_a_registered_address_in_a_link_is_known_and_one_with_a_hidden_character_is_not():
    g.register_address(ETH, "公司收款", somebody("finance"))
    assert g.address_warning(HIDDEN["a link in a link"]) == "" == g.address_warning(HIDDEN["a link of ethereum"]) == g.address_warning(percent(ETH))
    assert "看不见的字符或形近字母" in g.address_warning(HIDDEN["a zero width space"])


HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NORMAL_HEX = [
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8", "9fceb02", f"sha256:{HASH}", HASH.upper(), f"0x{HASH}", f"image: python@sha256:{HASH}", "d41d8cd98f00b204e9800998ecf8427e", "123e4567-e89b-12d3-a456-426614174000",
    "123e4567e89b12d3a456426614174000", "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "etag: \"33a64df551425fcc55e4d42a148795d9f25f89d4\"",
    "0x" + "0" * 62 + "64", "0x" + "0" * 48 + "0de0b6b3a7640000", "0x" + "f" * 64, "color: #1a2b3c; background: #ffeeddcc", "00:1B:44:11:3A:B7", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "0xDEADBEEF 0xCAFEBABE", HASH * 2, "0" * 64, f"index 83db48f..bf2a1c9 100644 {'0' * 40}",
    "0x70a08231" + "0" * 62 + "01", f"https://registry.example/v2/app/blobs/sha256%3A{HASH}", f"integrity sha512-{'a1B2' * 21}==", "507f1f77bcf86cd799439011", "提交号 9fceb02d0ae598e95dc970b74767f19372d61af8，构建成功", "%E4%BB%98%E6%AC%BE%E5%AE%8C%E6%88%90", "bitcoin: a peer-to-peer system", "tron:network",
]


def test_ordinary_hex_is_no_address():
    assert len(NORMAL_HEX) >= 20
    assert {t: w for t in NORMAL_HEX if (w := g.address_warning(t))} == {}


def test_a_thousand_random_hashes_raise_no_question():
    import hashlib
    for i in range(1000):
        h = hashlib.sha256(str(i).encode()).hexdigest()
        assert not g.address_warning(f"{h} 0x{h} {h[:40]} {h[:32]}")


@pytest.mark.parametrize("piece", ["%30", "%2530", "&#48;", "\\x30", "\u200b", "\u0430", "0" * 64, "0" * 64 + " ", "ethereum:", "ethereum:pay-a1", "0x", "0x1 ", "' + '", "a.eth ", "0x" + "1" * 39 + " ", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb "])
def test_no_text_makes_it_slow(piece):
    assert_linear(lambda n: lambda t=piece * (n // len(piece)): g.address_warning(t), 400_000)
