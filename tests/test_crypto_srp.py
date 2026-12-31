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
import pytest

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


# Public keys that are zero modulo N: zero, and N itself
ZERO_MODULO_N_KEYS = [bytes(384), bytes(SrpClient.to_byte_array(SrpClient("Pair-Setup", "123-45-678").n))]


@pytest.mark.parametrize("pub_key", ZERO_MODULO_N_KEYS, ids=["zero", "N"])
def test_client_rejects_server_public_key_zero_modulo_n(pub_key: bytes) -> None:
    """RFC 5054, section 2.5.3: the client aborts if B % N is zero."""
    client = SrpClient("Pair-Setup", "123-45-678")
    client.set_salt(bytearray(16))
    with pytest.raises(ValueError, match="zero modulo N"):
        client.set_server_public_key(pub_key)
    assert client.B is None


@pytest.mark.parametrize("as_int", [False, True], ids=["bytes", "int"])
@pytest.mark.parametrize("pub_key", ZERO_MODULO_N_KEYS, ids=["zero", "N"])
def test_server_rejects_client_public_key_zero_modulo_n(pub_key: bytes, as_int: bool) -> None:
    """RFC 5054, section 2.5.4: the server aborts if A % N is zero, which would make S zero."""
    server = SrpServer("Pair-Setup", "123-45-678")
    with pytest.raises(ValueError, match="zero modulo N"):
        server.set_client_public_key(int.from_bytes(pub_key, "big") if as_int else pub_key)
    assert server.A is None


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
