#
# Copyright 2019 aiohomekit team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import functools
import hashlib
from collections.abc import Callable
from typing import NamedTuple

import pytest

from aiohomekit.crypto import srp
from aiohomekit.crypto.srp import SrpClient, SrpServer

# To find short keys
# for _ in range(500000):
#    srp = SrpClient("Pair-Setup", "123-45-789")
#    pub_key_bytes = SrpClient.to_byte_array(srp.A)
#    if len(pub_key_bytes) < 384:
#        pprint.pprint(["found key", srp.a])


class ZeroSaltSrpServer(SrpServer):
    def _create_salt_bytes(self):
        return b"\x00" * 16


class LeadingZeroPrivateKeySrpClient(SrpClient):
    def generate_private_key(self):
        return 292137137271783308929690144371568755687


class LeadingZeroPrivateAndPublicKeySrpClient(SrpClient):
    def generate_private_key(self):
        return 70997313118674976963008287637113704817


class LeadingZeroPrivateKeySrpServer(SrpServer):
    def generate_private_key(self):
        return 292137137271783308929690144371568755687


class LeadingZeroPrivateAndPublicKeySrpServer(SrpServer):
    def generate_private_key(self):
        return 70997313118674976963008287637113704817


@pytest.mark.parametrize(
    "server_cls, client_cls",
    [
        (SrpServer, SrpClient),
        (ZeroSaltSrpServer, SrpClient),
        (SrpServer, LeadingZeroPrivateKeySrpClient),
        (SrpServer, LeadingZeroPrivateAndPublicKeySrpClient),
        (ZeroSaltSrpServer, LeadingZeroPrivateAndPublicKeySrpClient),
        (
            LeadingZeroPrivateAndPublicKeySrpServer,
            LeadingZeroPrivateAndPublicKeySrpClient,
        ),
        (LeadingZeroPrivateKeySrpServer, LeadingZeroPrivateAndPublicKeySrpClient),
    ],
)
def test_1(server_cls, client_cls):
    # step M1

    # step M2
    setup_code = "123-45-678"  # transmitted on second channel
    server: SrpServer = server_cls("Pair-Setup", setup_code)
    server_pub_key = server.get_public_key_bytes()
    server_salt = server.get_salt()

    # step M3
    client: SrpClient = client_cls("Pair-Setup", setup_code)
    client.set_salt(server_salt)
    client.set_server_public_key(server_pub_key)

    client_pub_key = client.get_public_key_bytes()
    clients_proof_bytes = client.get_proof_bytes()

    # step M4
    server.set_client_public_key(client_pub_key)
    server.get_shared_secret()
    assert server.verify_clients_proof_bytes(clients_proof_bytes) is True
    servers_proof = server.get_proof_bytes(clients_proof_bytes)

    # step M5
    assert client.verify_servers_proof_bytes(servers_proof) is True, (
        f"proof mismatch: server_key:{server.b} client_key:{client.a} server_salt:{server.salt}"
    )


class LeadingZeroPublicKeySrpServer(ZeroSaltSrpServer):
    """Zero salt plus this private key gives a public key B with a leading zero byte."""

    def generate_private_key(self) -> int:
        return 1336


def test_server_public_key_with_stripped_leading_zero() -> None:
    """A server that sends B without its leading zero byte must still pair."""
    setup_code = "123-45-678"
    server = LeadingZeroPublicKeySrpServer("Pair-Setup", setup_code)
    stripped_pub_key = SrpServer.to_byte_array(server.get_public_key())
    assert len(stripped_pub_key) == 383

    client = SrpClient("Pair-Setup", setup_code)
    client.set_salt(server.get_salt())
    client.set_server_public_key(stripped_pub_key)
    assert client.B_b == server.get_public_key_bytes()

    server.set_client_public_key(client.get_public_key_bytes())
    clients_proof_bytes = client.get_proof_bytes()
    assert server.verify_clients_proof_bytes(clients_proof_bytes) is True
    assert client.verify_servers_proof_bytes(server.get_proof_bytes(clients_proof_bytes)) is True


# An independent SRP-6a reference that encodes values like each accessory below.
# It uses only hashlib and int, so it does not depend on the code under test.
# The 3072-bit group of RFC 5054, appendix A
REF_N = int(
    """\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08\
8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B\
302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9\
A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6\
49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8\
FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D\
670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C\
180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D\
04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D\
B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226\
1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C\
BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC\
E0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF""",
    16,
)
REF_G = 5
REF_WIDTH = 384
REF_PIN = "123-45-678"
SEQ_SALT = bytes(range(16))


def _h(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def _pad(value: int) -> bytes:
    return value.to_bytes(REF_WIDTH, "big")


def _strip(value: int) -> bytes:
    return _pad(value).lstrip(b"\x00")


class Peer(NamedTuple):
    """How an accessory encodes B on the wire, A and B in M1, S in K, and K in M1 and M2."""

    send_b: Callable[[int], bytes]
    a_in_m1: Callable[[int], bytes]
    b_in_m1: Callable[[int], bytes]
    s_in_k: Callable[[int], bytes]
    strip_k: bool = False


PEERS = {
    # HomeKitADK fb201f9: HAPPairingPairSetup.c:273-281, PAL/Crypto/OpenSSL/HAPOpenSSL.c:275-333;
    # brutella/hc with tadglines/go-pkgs crypto/srp encodes the same way
    "adk": Peer(_strip, _strip, _strip, _strip),
    # HAP-python 5.2.0 pyhap/hsrp.py:84-131 and hap_handler.py:334,390 (A as sent: padded)
    "hap-python": Peer(_strip, _pad, _strip, _strip, strip_k=True),
    # HAP-NodeJS with @homebridge/fast-srp 2.0.5 src/srp.ts:181-186,267-303,321-363
    "hap-nodejs": Peer(_pad, _pad, _pad, _pad),
    # HomeSpan src/SRP.cpp:119-241
    "homespan": Peer(_pad, _strip, _strip, _pad),
    # The test accessory in tests/accessoryserver.py before #628
    "aiohomekit-628": Peer(_strip, _pad, _pad, _pad),
}


class Pairing(NamedTuple):
    A: int
    B: int
    S: int
    K: bytes
    M1: bytes
    M2: bytes


REF_X = int.from_bytes(_h(SEQ_SALT, _h(b"Pair-Setup:" + REF_PIN.encode())), "big")
REF_K = int.from_bytes(_h(_pad(REF_N), _pad(REF_G)), "big")


@functools.cache
def _power(base: int, exponent: int) -> int:
    return pow(base, exponent, REF_N)


def _server_public_key(b: int) -> int:
    return (REF_K * _power(REF_G, REF_X) + _power(REF_G, b)) % REF_N


@functools.cache
def _pairing(a: int, b: int, peer: Peer = PEERS["adk"]) -> Pairing:
    """Return A, B, S and the K, M1 and M2 of the accessory for client secret a and accessory secret b."""
    v = _power(REF_G, REF_X)
    A = _power(REF_G, a)
    B = _server_public_key(b)
    u = int.from_bytes(_h(_pad(A), _pad(B)), "big")
    S = pow(A * pow(v, u, REF_N), b, REF_N)
    K = _h(peer.s_in_k(S))
    if peer.strip_k:
        K = K.lstrip(b"\x00")
    group = bytes(n ^ g for n, g in zip(_h(_pad(REF_N)), _h(bytes([REF_G]))))
    M1 = _h(group, _h(b"Pair-Setup"), SEQ_SALT, peer.a_in_m1(A), peer.b_in_m1(B), K)
    M2 = _h(_pad(A), M1, K)
    return Pairing(A, B, S, K, M1, M2)


def _leading_zero_bytes(ref: Pairing) -> set[str]:
    values = {"A": _pad(ref.A), "B": _pad(ref.B), "S": _pad(ref.S), "K": ref.K, "M1": ref.M1, "M2": ref.M2}
    return {name for name, value in values.items() if value[0] == 0}


# K, M1 and M2 for client secret 10**30 + i and accessory secret 2 * 10**30 + j, from
# the SRP functions of HomeKitADK fb201f9 PAL/Crypto/OpenSSL/HAPOpenSSL.c:113-341
# compiled against OpenSSL 3, with the accessory's B, S, K, M1 and M2 as the ADK
# computes them for A sent padded.
ADK_KNOWN_ANSWERS = {
    (865, 865): bytes.fromhex(
        "6accbda15445ca68660e6e7f116da1e450a9661e5dfe631b035a58eb8e22d56e618c8bc80b3ed2ec3e26ef04501ee5b6"
        "d6ce906f9762a65d0432a7564b8364f978f9d60b7905e1f9ebee709803bbd9ab45ccf59a741621f0d8e351626188875c"
        "6c54219f2ecdd2616f5900ed6c7923529af6c3109aced1aed4dff33116916c26464ff1fa994221a724b45c6971d4186b"
        "4cf4903555a1e58a76a41b1bab89772412f5bbf34d32de3f3811a2ff7da5a170ce14577f671b0edfd61ea1c32c35be65"
    ),
    (1, 865): bytes.fromhex(
        "8819b3b7b1a821c54ed3be36fc586c3ac4e6724c29e05036e0dfc3291fcbfade8c4ed5c4a0eaf9aed91fb209ca367836"
        "e8d99fed1de7d2e2918fa0a21e0d90a2e108ee343b3f2cecd1afaab72eaf9bede1b2a8049d26f2c6306559e408c03fca"
        "c3390efde84281beca2a27803de3ec0b2b2e5746bc89b4852689c1f685b7dd292bb4d50cfa68b456dd104b6b1df47a21"
        "619ec429f576db8f1a90142dde076b5296c9d43f5391cd6e0ff2530ce8f4256482e10054c98ec41ea4c7bc8f1b2668d3"
    ),
    (186, 186): bytes.fromhex(
        "897cb228a8e4a1dc964bbf10b405c49c8d95a1c9280b5b8a23ce7b1879c76532a34f23157b2337f0564da32c78942b18"
        "75ace644446fac63c610f89064dc70d9db05e971724134c2bb35459da09042c01c282abd1999c818f8c58c0a5d2570b5"
        "a75f1a00f9ec74132bff3c655ddbf4283be029afcefe61f7690bbdb3babec4cb0dfcf6bb3eeba1b091897982fafdf45f"
        "81a55b65d81335ff6bece2400790078e51bd22b1e562225f274ad83a494be0b847c066cb6d79afe185dcab502f9aa5e0"
    ),
    (1, 186): bytes.fromhex(
        "b05c3971a93484871e404948121578696ef3fda85ae3d261cce16cbf6758bb840adc9e965f11e14e527818adc6c597d7"
        "296beda3b246b3223fbec30e7656e70efe820cf33b8d94e2d259742afed2c8ef517f1eb3bea8113a1d98de8ad0091296"
        "14fc014d1283a914ac1c0bcafe4c51f99fcb82744b9dda3a52ec969e911f25bf19d7bd384ab42bdeaea250420294a639"
        "f867599604bd34722acb2308a8b5f5930d2ec39f79593024a439709a176d90a901fffcd827b6c05a2cd29e59d8eb725f"
    ),
    (583, 583): bytes.fromhex(
        "0013d318930ff0486636f1ebabd325e5415efebb3f040b50ce89d9af60e7d396dda421ac23f00de5a7a032c059061369"
        "e9ea8a6f8f37dba5a50d48bddaf85668db09ea295552bbff4ea75096990dbba7b5081c25fa02591c2f763d8a6fc317b3"
        "37f37cd015b4468c2c14fe1686372dfbdb22bd42aef92e581cf114594aae995aafc8f17e089982346d16c6765c1e6e06"
        "292c10008e310feb7b9e166870ce3ab4c8a89a9bd9cd299d1467487c34a4672028a6b9a0c8d43a4fd8537ac409ea8026"
    ),
    (1, 583): bytes.fromhex(
        "72a864c59bdb10657e9fb8522aa4d24ec937a1f7e0b2d7b374f1dccf73c8759fdd7a7cffec53d13e1bb51cc785768418"
        "0f9ad545da527b3e19a211184a90d3b9fa557be2b63dd9e1e7817187da7a0df355f690acf75c036857ee2a66c710526b"
        "babc771f1ec20ff6e1bc2db3a6d4f23e482135608b26043221cd90820327b8072aca4117e015f182b517aae7a1b97be7"
        "4ffb6c9001f6a119e042dcb36eec7b6f0ba5848f5d98fc2539c4c64d05da3a8edcde0e084a801e3b45197f50eb1ea237"
    ),
    (563, 563): bytes.fromhex(
        "79c257792c6d510d07cebd634d3da924dc87778fc760bf81beb1f4d02c6c9d018b9247d7aa762c70cb335db4a1794030"
        "bba5cd6147dce060d5e20e9ff1f25e87c238bf0a393f876917affacbde7fbf9f73cfa234a99b4adf0005ad7fd647ab63"
        "3b5c845212b24bf842160b0612696403b93e5b7e3d36f1f2b8428e1f02be090e4bb1bd95cdaabee229f74f2e0378bdbe"
        "fefb42a2e9979bb9c8af58b77787012721efd1eddcf6fe28e4afcffa086c889e2c3e1653833cf577cb48e0aa005178c1"
    ),
    (100, 100): bytes.fromhex(
        "4296fbde998989f3b70351967591cc273bad8a0167588e4fea5e76f75966168fa662aed9a0dacfe63146c3ef198b817f"
        "1800e3ca22a331f3a1a701d3dead0ad18baf7c907a4e09400b568438676a4e33facd7b53ff99c718e7628064809fb2a9"
        "10b413a26a4b049f7081ed84bbfb0f443b43476cb599da03da24a94ee8ac73be002f08d4f99073985bf17b960b86819e"
        "8e89100dcdddc43223617015eb1e54abdca9804ee7a5f7b623d7a450374ef7359f5b8ad7e8613b9a606c7ebb133b7963"
    ),
}
# The first key drawn, and the accessory secret, give a leading zero byte in this value only.
# A client that draws again takes 10**30 + 1, which gives no leading zero byte in A, S or K.
CASES = {"A": (865, 865), "S": (186, 186), "K": (583, 583), "B": (563, 563), "M2": (100, 100)}
SECOND_KEY = 10**30 + 1


def _fixed_keys_client(case: str, client_cls: type[SrpClient] = SrpClient) -> SrpClient:
    keys = iter([10**30 + CASES[case][0], SECOND_KEY])

    class FixedKeysSrpClient(client_cls):
        def generate_private_key(self) -> int:
            return next(keys)

    return FixedKeysSrpClient("Pair-Setup", REF_PIN)


def _client(case: str, send_b: Callable[[int], bytes], client_cls: type[SrpClient] = SrpClient) -> SrpClient:
    j = CASES[case][1]
    client = _fixed_keys_client(case, client_cls)
    client.set_salt(bytearray(SEQ_SALT))
    client.set_server_public_key(send_b(_server_public_key(2 * 10**30 + j)))
    return client


def _adk_accessory(case: str, public_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Return the ADK's K, M1 and M2 for the A that the client sent."""
    i, j = CASES[case]
    key = {_pad(_power(REF_G, 10**30 + n)): n for n in (i, 1)}[public_key]
    blob = ADK_KNOWN_ANSWERS[(key, j)]
    return blob[:64], blob[64:128], blob[128:]


@pytest.mark.parametrize("case", list(CASES))
def test_reference_matches_adk(case: str) -> None:
    """The reference gives the ADK's K, M1 and M2, with a leading zero byte in the case's value only."""
    i, j = CASES[case]
    for key in (i, 1) if case in {"A", "S", "K"} else (i,):
        ref = _pairing(10**30 + key, 2 * 10**30 + j)
        assert _leading_zero_bytes(ref) == ({case} if key == i else set())
        blob = ADK_KNOWN_ANSWERS[(key, j)]
        assert ref[3:] == (blob[:64], blob[64:128], blob[128:])


@pytest.mark.parametrize("case", ["A", "S"])
def test_client_pairs_with_adk_when_key_gives_leading_zero(case: str) -> None:
    """The ADK hashes A and S without leading zero bytes, so the client avoids them."""
    client = _client(case, _strip)
    K, M1, M2 = _adk_accessory(case, client.get_public_key_bytes())
    assert client.get_proof_bytes() == M1
    assert client.verify_servers_proof_bytes(M2) is True
    assert client.get_session_key_bytes() == K


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="unchanged: the ADK hashes B stripped")
def test_client_pairs_with_adk_when_b_has_leading_zero() -> None:
    """The ADK sends and hashes B without its leading zero byte; the client hashes it padded."""
    client = _client("B", _strip)
    K, M1, _ = _adk_accessory("B", client.get_public_key_bytes())
    assert client.get_session_key_bytes() == K
    assert client.get_proof_bytes() == M1


def _check_client_pairs(peer_name: str, case: str) -> None:
    peer = PEERS[peer_name]
    j = CASES[case][1]
    client = _client(case, peer.send_b)
    ref = _pairing(client.a, 2 * 10**30 + j, peer)  # the accessory, for the A that the client sent
    assert client.get_public_key_bytes() == _pad(ref.A)
    assert client.get_proof_bytes() == ref.M1
    assert client.verify_servers_proof_bytes(ref.M2) is True
    assert client.get_session_key_bytes() == ref.K


@pytest.mark.parametrize(
    "peer_name, case",
    [
        # Failed before: these accessories hash this value without its leading zero byte
        ("hap-python", "S"),
        ("hap-python", "K"),
        ("homespan", "A"),
        # Paired before: HAP-NodeJS, the #628 test accessory and SrpServer hash A, S and K padded
        ("hap-nodejs", "A"),
        ("hap-nodejs", "S"),
        ("hap-nodejs", "K"),
    ],
)
def test_client_pairs_with_peer_when_key_gives_leading_zero(peer_name: str, case: str) -> None:
    """With A, S and K at full width, every accessory encodes them the same way."""
    _check_client_pairs(peer_name, case)


@pytest.mark.parametrize(
    "peer_name",
    [
        "hap-nodejs",
        "aiohomekit-628",
        *(
            pytest.param(name, marks=pytest.mark.xfail(strict=True, reason="unchanged: hashes B stripped"))
            for name in ("hap-python", "homespan")
        ),
    ],
)
def test_client_pairs_with_peer_when_b_has_leading_zero(peer_name: str) -> None:
    """Unchanged: the client hashes B padded, as HAP-NodeJS and the #628 test accessory do."""
    _check_client_pairs(peer_name, "B")


def test_client_keeps_public_key_once_returned() -> None:
    """A returned before the salt and B are set does not change, even if S then has a leading zero byte."""
    i, j = CASES["S"]
    client = _fixed_keys_client("S")
    public_key = client.get_public_key_bytes()
    client.set_salt(bytearray(SEQ_SALT))
    client.set_server_public_key(_pad(_server_public_key(2 * 10**30 + j)))
    assert client.get_public_key_bytes() == public_key
    assert client.get_proof_bytes() == _pairing(10**30 + i, 2 * 10**30 + j, PEERS["hap-nodejs"]).M1


@pytest.mark.parametrize("case", ["A", "S"])
def test_client_bounds_private_key_draws(case: str) -> None:
    """A subclass that always returns the same key gets that key after a bounded number of draws."""
    i, j = CASES[case]
    draws = 0

    class SameKeySrpClient(SrpClient):
        def generate_private_key(self) -> int:
            nonlocal draws
            draws += 1
            return 10**30 + i

    client = SameKeySrpClient("Pair-Setup", REF_PIN)
    client.set_salt(bytearray(SEQ_SALT))
    client.set_server_public_key(_pad(_server_public_key(2 * 10**30 + j)))
    assert draws == srp.MAX_PRIVATE_KEY_DRAWS
    assert client.get_proof_bytes() == _pairing(10**30 + i, 2 * 10**30 + j, PEERS["hap-nodejs"]).M1


def test_client_computes_shared_secret_once_per_key() -> None:
    """S is computed once for each key drawn, and K comes from it."""
    calls = 0

    class CountingSrpClient(SrpClient):
        def get_shared_secret(self) -> int:
            nonlocal calls
            calls += 1
            return super().get_shared_secret()

    client = _client("S", _strip, CountingSrpClient)
    _, _, M2 = _adk_accessory("S", client.get_public_key_bytes())
    assert client.verify_servers_proof_bytes(M2) is True
    assert calls == 2


def test_client_compares_proof_as_64_bytes() -> None:
    """M2 compares as 64 bytes: a shorter proof is zero-extended, a longer one never matches."""
    client = _client("M2", _strip)
    _, _, M2 = _adk_accessory("M2", client.get_public_key_bytes())
    assert M2[0] == 0
    assert client.verify_servers_proof_bytes(M2) is True
    assert client.verify_servers_proof_bytes(M2[1:]) is True
    assert client.verify_servers_proof(int.from_bytes(M2, "big")) is True
    assert client.verify_servers_proof_bytes(b"\x00" + M2) is False
    assert client.verify_servers_proof(int.from_bytes(M2, "big") + (1 << 512)) is False
    assert client.verify_servers_proof(-1) is False
