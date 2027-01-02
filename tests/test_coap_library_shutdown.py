"""Interrupt an established CoAP session while a response is still pending."""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from aiocoap import Context, Message
from aiocoap.error import Error, LibraryShutdown
from aiocoap.numbers.codes import Code

from aiohomekit.characteristic_cache import CharacteristicCacheMemory
from aiohomekit.controller.coap import connection as coap
from aiohomekit.controller.coap.controller import CoAPController
from aiohomekit.controller.coap.pairing import CoAPPairing
from aiohomekit.controller.coap.pdu import OpCode
from aiohomekit.controller.coap.structs import Pdu09Database
from aiohomekit.exceptions import AccessoryDisconnectedError
from aiohomekit.utils import _BACKGROUND_TASKS
from tests.test_controller_coap import database_nanoleaf_bulb

ON = (1, 51)
# Successful response to a single read (transaction 0, bool true).
ON_RESPONSE = b"\x02\x00\x00\x03\x00\x01\x01\x01"


class Client:
    """Complete a synthetic handshake, then hold the application POST open."""

    def __init__(self, *args, **kwargs):
        self.sent = asyncio.Event()
        self.response = asyncio.get_running_loop().create_future()
        self.requests = []
        self.shutdown = AsyncMock()

    def request(self, message):
        if message.opt.uri_path == ("2",):
            return self._completed(b"")
        self.requests.append(message)
        if message.payload[1] == OpCode.UNK_0B_SUBSCRIBE.value:
            return self._completed(b"\x02\x00\x00\x00\x00")
        self.sent.set()
        return self

    def _completed(self, payload):
        response = asyncio.get_running_loop().create_future()
        response.set_result(Message(code=Code.CHANGED, payload=payload))
        return SimpleNamespace(response=response)

    def reply(self):
        self.response.set_result(Message(code=Code.CHANGED, payload=ON_RESPONSE))


@pytest.fixture
async def pairing(mock_asynczeroconf, monkeypatch):
    def keys(data):
        yield [], []
        return None, Mock(return_value=bytes(32))

    def passthrough(nonce, data, aad):
        return data

    # Exercise the actual session setup, keeping the PDUs in plaintext for assertions.
    cipher = Mock()
    cipher.encrypt.side_effect = cipher.decrypt.side_effect = passthrough
    monkeypatch.setattr(Context, "create_server_context", AsyncMock(side_effect=Client))
    monkeypatch.setattr(coap, "get_session_keys", keys)
    monkeypatch.setattr(coap, "ChaCha20Poly1305", Mock(return_value=cipher))
    pairing = CoAPPairing(
        CoAPController(CharacteristicCacheMemory(), mock_asynczeroconf),
        {"AccessoryIP": "2001:db8::1", "AccessoryPort": 5683, "AccessoryPairingID": "test"},
    )
    connection = pairing.connection
    connection.info = Pdu09Database.decode(database_nanoleaf_bulb)
    await connection.do_pair_verify(pairing.pairing_data)
    connection.connect = AsyncMock(wraps=connection.connect)
    # Reconnect with the same database and let the next read complete.
    connection.get_accessory_info = AsyncMock(side_effect=lambda: connection.enc_ctx.coap_ctx.reply())
    return pairing


@asynccontextmanager
async def _pending(client, operation):
    task = asyncio.create_task(operation)
    try:
        async with asyncio.timeout(3):
            await client.sent.wait()
            assert not client.response.done()
            yield task
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_endpoint_change_during_poll(pairing):
    """The next poll can reconnect before the old shutdown returns."""
    connection = pairing.connection
    old = connection.enc_ctx
    client = old.coap_ctx
    failure = LibraryShutdown()
    finish = asyncio.Event()

    async def shutdown():
        client.response.set_exception(failure)
        await finish.wait()

    client.shutdown.side_effect = shutdown
    pairing.description = SimpleNamespace(name="Test", address="2001:db8::1", port=5683, state_num=1)
    changed = SimpleNamespace(address="2001:db8::2", port=5683, state_num=1, config_num=-1)
    pairing.subscriptions.add(ON)

    async with _pending(client, pairing.get_characteristics([ON])) as poll:
        assert client.requests[0].get_request_uri() == "coap://[2001:db8::1]:5683/"
        before = set(_BACKGROUND_TASKS)
        pairing._async_description_update(changed)
        (closing,) = _BACKGROUND_TASKS - before
        try:
            with pytest.raises(AccessoryDisconnectedError) as err:
                await poll
            assert err.value.__cause__ is failure
            assert not pairing.is_connected
            assert old.coap_ctx is None
            assert len(client.requests) == 1
            client.shutdown.assert_awaited_once()
            connection.connect.assert_not_awaited()

            assert await pairing.get_characteristics([ON]) == {ON: {"value": True}}
            connection.connect.assert_awaited_once_with(pairing.pairing_data)
            connection.get_accessory_info.assert_awaited_once()
            new = connection.enc_ctx
            subscribe, read = new.coap_ctx.requests
            assert subscribe.payload[1] == OpCode.UNK_0B_SUBSCRIBE.value
            assert read.payload[1] == OpCode.CHAR_READ.value
            assert read.get_request_uri() == "coap://[2001:db8::2]:5683/"
        finally:
            finish.set()
            await closing

    assert connection.enc_ctx is new
    assert pairing.is_connected
    new.coap_ctx.shutdown.assert_not_awaited()


async def test_interrupted_write_is_not_replayed(pairing):
    session = pairing.connection.enc_ctx
    client = session.coap_ctx
    failure = LibraryShutdown()
    async with _pending(client, pairing.put_characteristics([(*ON, True)])) as write:
        client.response.set_exception(failure)
        with pytest.raises(AccessoryDisconnectedError) as err:
            await write
    assert err.value.__cause__ is failure
    assert not pairing.is_connected
    assert client.requests[0].payload[1] == OpCode.CHAR_WRITE.value

    # A caller retaining the closed session must not advance its send counter.
    with pytest.raises(AccessoryDisconnectedError):
        await session.post_bytes(b"next")
    assert session.send_ctr == 1
    assert len(client.requests) == 1
    client.shutdown.assert_not_awaited()
    pairing.connection.connect.assert_not_awaited()

    assert await pairing.get_characteristics([ON]) == {ON: {"value": True}}
    (read,) = pairing.connection.enc_ctx.coap_ctx.requests
    assert read.payload[1] == OpCode.CHAR_READ.value


@pytest.mark.parametrize("replace_session", [True, False], ids=["session", "transport"])
async def test_late_shutdown_does_not_discard_replacement(pairing, replace_session):
    connection = pairing.connection
    client = connection.enc_ctx.coap_ctx
    async with _pending(client, pairing.get_characteristics([ON])) as poll:
        if replace_session:
            connection.enc_ctx = None
            await connection.do_pair_verify(pairing.pairing_data)
        else:
            connection.enc_ctx.coap_ctx = Client()
        new = connection.enc_ctx
        transport = new.coap_ctx
        client.response.set_exception(LibraryShutdown())
        with pytest.raises(AccessoryDisconnectedError):
            await poll
    assert connection.enc_ctx is new
    assert pairing.is_connected
    assert new.coap_ctx is transport
    assert not transport.requests
    transport.shutdown.assert_not_awaited()


async def test_pairing_shutdown_preserves_library_shutdown(pairing):
    client = pairing.connection.enc_ctx.coap_ctx
    failure = LibraryShutdown()
    async with _pending(client, pairing.get_characteristics([ON])) as poll:
        await pairing.shutdown()
        client.response.set_exception(failure)
        with pytest.raises(LibraryShutdown) as err:
            await poll
    assert err.value is failure
    pairing.connection.connect.assert_not_awaited()
    client.shutdown.assert_not_awaited()


async def test_cancelled_poll_propagates(pairing):
    client = pairing.connection.enc_ctx.coap_ctx
    async with _pending(client, pairing.get_characteristics([ON])) as poll:
        poll.cancel()
        with pytest.raises(asyncio.CancelledError):
            await poll
    assert client.response.cancelled()
    assert len(client.requests) == 1
    client.shutdown.assert_not_awaited()


async def test_unrelated_coap_error_propagates(pairing):
    client = pairing.connection.enc_ctx.coap_ctx
    error = Error("other failure")
    async with _pending(client, pairing.get_characteristics([ON])) as poll:
        client.response.set_exception(error)
        with pytest.raises(Error) as err:
            await poll
    assert err.value is error
    assert pairing.is_connected


async def test_healthy_poll_keeps_session(pairing):
    session = pairing.connection.enc_ctx
    client = session.coap_ctx
    client.reply()

    assert await pairing.get_characteristics([ON]) == {ON: {"value": True}}
    assert pairing.connection.enc_ctx is session
    assert pairing.is_connected
    assert session.send_ctr == session.recv_ctr == 1
    assert len(client.requests) == 1
    client.shutdown.assert_not_awaited()
    pairing.connection.connect.assert_not_awaited()
