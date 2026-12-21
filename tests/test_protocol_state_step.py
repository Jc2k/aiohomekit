import pytest

from aiohomekit.exceptions import InvalidError
from aiohomekit.protocol import handle_state_step
from aiohomekit.protocol.tlv import TLV


def test_duplicate_state_tlv_is_tolerated():
    # Some accessories (e.g. Rubetek bridge) send the State TLV twice in M6;
    # decoding merges consecutive TLVs of the same type into b"\x06\x06".
    response = dict(TLV.decode_bytes(b"\x06\x01\x06\x06\x01\x06"))
    handle_state_step(response, TLV.M6)


def test_wrong_state_still_rejected():
    response = dict(TLV.decode_bytes(b"\x06\x01\x05\x06\x01\x05"))
    with pytest.raises(InvalidError):
        handle_state_step(response, TLV.M6)
