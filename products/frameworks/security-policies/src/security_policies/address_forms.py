"""Forms of a payment address that nobody can be sure about: a name instead of an address, an address inside a longer word, one that was cut into pieces, a wrong checksum, the zero
address, one behind invisible or lookalike characters, and one in the data of a contract call. Each of them is a reason to ask a person. None of them is read as "there is no address"."""
from __future__ import annotations

import html
import re
import unicodedata
from urllib.parse import unquote

from .text_security import normalise

_ETH = re.compile(r"0x[0-9a-fA-F]{40,}")
_BASE58 = re.compile(r"(?<![0-9A-Za-z_-])(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})(?![0-9A-Za-z_-])")
_IBAN = re.compile(r"(?<![0-9A-Za-z])[A-Z]{2}\d{2}(?: ?[0-9A-Z]{4}){2,7}(?: ?[0-9A-Z]{1,3})?(?![0-9A-Za-z])")
_NAME = re.compile(r"(?<![\w.@/-])(?:[\w-]{1,63}\.){1,4}(?:(eth)|crypto|bnb|nft|wallet|trx|sats)(?![\w(-]|\.\w)", re.I)
_OBJECTS = {"web3", "this", "window", "self", "globalthis", "ethers", "provider", "node", "w3"}  # web3.eth is a part of a program
_ABOUT_MONEY = re.compile(r"付款|收款|转账|打款|汇款|支付|钱包|充值|提现|\bpay(?:ment|ee|out|s)?\b|\btransfer|\bwallet|\bwithdraw|\bdeposit|\bbtc\b|bitcoin|\busdt\b|\btron\b|\btrc20\b|\biban\b|\bsend\s+(?:funds|money|to)\b", re.I)
_JOIN = re.compile(r"""["'`]\s{0,20}(?:[+.&,]|\.\.|\|\|)?\s{0,20}["'`]""")
_GAP = " \t\r\n\"'`+,.&|\\()[]_-"
AROUND = 100     # characters before and after, in which a word about money makes a wrong checksum worth a question
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
_ESCAPE = re.compile(r"\\u\{?([0-9a-fA-F]{4,6})\}?|\\x([0-9a-fA-F]{2})")
# Links that open a wallet: EIP-681 for Ethereum, and the same form for others. The address after them may be of a kind that is not checked here.
_WALLET_LINK = re.compile(r"(?<![\w.-])(?:ethereum|bitcoin|bitcoincash|litecoin|dogecoin|tron|solana|ripple|xrpl|monero|cardano|lightning):(?:pay-)?(?=[a-zA-Z]*\d)[A-Za-z0-9][\w.-]{19,}", re.I)
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9a-fA-F]{64,})(?![0-9A-Za-z])")
_FILLER = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800}  # letters that show nothing
_LOOKALIKE = str.maketrans("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧαορνχһӏ", "ABEZHIKMNOPTYXaopvxhl")
PIECES = 8       # an address in more pieces than this is a dump of bytes

_ROUND = [0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B,
          0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008]


def keccak256(data: bytes) -> bytes:
    """The hash of Ethereum. hashlib.sha3_256 pads in another way, so it gives another value."""
    mask, rate = (1 << 64) - 1, 136
    rot = lambda x, n: ((x << n) | (x >> (64 - n))) & mask if n else x
    data = bytearray(data + b"\x01" + b"\x00" * ((-len(data) - 1) % rate))
    data[-1] |= 0x80
    a = [0] * 25
    for at in range(0, len(data), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(data[at + 8 * i:at + 8 * i + 8], "little")
        for rc in _ROUND:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            d = [c[x - 1] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
            a = [a[i] ^ d[i % 5] for i in range(25)]
            b, x, y, cur = a[:], 1, 0, a[1]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                b[x + 5 * y], cur = rot(cur, (t + 1) * (t + 2) // 2 % 64), a[x + 5 * y]
            a = [b[i] ^ (~b[i // 5 * 5 + (i + 1) % 5] & mask & b[i // 5 * 5 + (i + 2) % 5]) for i in range(25)]
            a[0] ^= rc
    return b"".join(x.to_bytes(8, "little") for x in a[:4])


def eip55(address: str) -> bool:
    """Is the spelling in capital and small letters right? An address in one of them alone says nothing about it, and that is allowed."""
    h = address[2:]
    if h in (h.lower(), h.upper()):
        return True
    digest = keccak256(h.lower().encode()).hex()
    return all(c == (c.upper() if int(d, 16) >= 8 else c.lower()) for c, d in zip(h, digest))


def _pieces(text: str) -> list[str]:
    """0x and 40 digits with quotes, plus signs, spaces or line ends between them. The values of a tool call stand on lines of their own, so two fields in a row are read too."""
    out = []
    for m in re.finditer("0x", text):
        digits, groups, i, gap = 0, 1, m.end(), 0
        while i < len(text) and digits < 41 and gap <= 20 and groups <= PIECES:
            c = text[i]
            if c in "0123456789abcdefABCDEF":
                groups, digits, gap = groups + (gap > 0 and digits > 0), digits + 1, 0
            elif c in _GAP:
                gap += 1
            else:
                break
            if digits == 40 and (i + 1 == len(text) or not text[i + 1].isalnum()):
                if 1 < groups <= PIECES:
                    out.append(text[m.start():i + 1])
                break
            i += 1
    return out


def decoded(text: str) -> str:
    """The text as the program reads it that opens the link or the page: %30%78, &#48;x and \\u0030x are 0x."""
    for _ in range(3):  # encoded twice is a link inside a link
        after = unquote(text, errors="replace") if _PERCENT.search(text) else text
        after = html.unescape(after) if "&#" in after else after
        after = _ESCAPE.sub(lambda m: chr(min(int(m[1] or m[2], 16), 0x10FFFF)), after) if "\\" in after else after
        if after == text:
            break
        text = after
    return text


def shown(text: str) -> str:
    """The text as a person sees it: without invisible characters and accents, and with Latin letters in the place of the ones that look the same."""
    if not text.isascii():
        text = "".join(c for c in unicodedata.normalize("NFKD", text) if ord(c) not in _FILLER and unicodedata.category(c) not in ("Cf", "Mn"))
        text = normalise(text).translate(_LOOKALIKE)
    return re.sub(r"(?<![0-9A-Za-z])[Oo][xX](?=[0-9a-fA-F]{40}(?![0-9A-Za-z]))", "0x", text)


def in_call_data(text: str) -> bool:
    """A contract call is a selector of 4 bytes and words of 32 bytes. An address is 20 bytes with 12 zero bytes before it. A hash does not begin with 12 zero bytes, and a number that is
    smaller than 2**144 has more of them, so neither is taken for one."""
    for m in _HEX.finditer(text):
        run = m[1]
        for at in range(8 if len(run) % 64 == 8 else 0, len(run) - 63, 64):
            word = run[at:at + 64]
            if word.startswith("0" * 24) and not word.startswith("0" * 28) and len(set(word[24:].lower())) >= 4:
                return True
    return False


def doubtful(text: str, sure: set[str], certain) -> list[str]:
    """Why a person has to look, without the addresses themselves. `sure`: those that were read without a doubt. `certain(text)` finds them in another text."""
    out = {}
    for m in _ETH.finditer(text):
        n, before, after = len(m[0]) - 2, text[m.start() - 1:m.start()], text[m.end():m.end() + 1]
        if n == 40 and len(set(m[0][2:].lower())) < 4:
            out["零地址或占位的地址"] = True
        elif n == 40 and (before.isalnum() or after.isalnum()) or 40 < n < 64:
            out["夹在更长的字母和数字中的地址"] = True
    if _pieces(text) or (joined := _JOIN.sub("", text)) != text and set(certain(joined)) - sure:
        out["分成几段的地址"] = True
    money = lambda m: _ABOUT_MONEY.search(text[max(0, m.start() - AROUND):m.end() + AROUND])
    seen = shown(text)
    if seen != text and (set(certain(seen)) - sure or in_call_data(seen) and not in_call_data(text)):
        out["混有看不见的字符或形近字母的地址"] = True
    if in_call_data(text):
        out["合约调用数据中按 32 字节补齐的地址"] = True
    if any(not certain(m[0].partition(":")[2].removeprefix("pay-")) for m in _WALLET_LINK.finditer(text)):
        out["付款链接中的地址"] = True
    for m in _NAME.finditer(text):
        if m[0].split(".")[0].lower() not in _OBJECTS and (m[1] or money(m)):
            out["用名称代替的地址（例如 ENS），不知道它指向谁"] = True
    for rx in (_BASE58, _IBAN):
        if any(not certain(m[0]) and money(m) for m in rx.finditer(text)):
            out["校验和不对的地址"] = True
    return list(out)
