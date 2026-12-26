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


@pytest.mark.parametrize("piece", ["0x", "0x1 ", "' + '", "a.eth ", "0x" + "1" * 39 + " ", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb "])
def test_no_text_makes_it_slow(piece):
    assert_linear(lambda n: lambda t=piece * (n // len(piece)): g.address_warning(t), 400_000)
