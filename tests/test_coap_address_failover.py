"""CoAP must not remain pinned to an unreachable advertised address."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call, patch

import pytest
from aiocoap import Message
from aiocoap.error import NetworkError
from aiocoap.numbers.codes import Code

from aiohomekit.controller.coap.connection import CoAPHomeKitConnection
from aiohomekit.controller.coap.pairing import CoAPPairing
from aiohomekit.exceptions import AccessoryDisconnectedError, AuthenticationError, IncorrectPairingIdError
from aiohomekit.utils import _BACKGROUND_TASKS

FIRST = "[2001:db8::1]:5683"
SECOND = "[2001:db8::2]:5683"
THIRD = "192.0.2.3:5683"


def description(*hosts, port=5683):
    # Avoid scheduling an unrelated accessory refresh on discovery.
    return SimpleNamespace(
        address=hosts[0], addresses=list(hosts), port=port, name="test", config_num=-1, state_num=1
    )


def make_pairing(host="2001:db8::1"):
    controller = Mock()
    controller._char_cache.get_map.return_value = None
    pairing = CoAPPairing(
        controller,
        {"AccessoryPairingID": "00:00:00:00:00:01", "AccessoryIP": host, "AccessoryPort": 5683},
    )
    pairing.description = description(host, "2001:db8::2")
    pairing.connection.get_accessory_info = AsyncMock()
    return pairing


@pytest.mark.parametrize("failure", [TimeoutError(), NetworkError("unreachable")])
async def test_pairing_tries_next_advertised_address(failure):
    """A failing first route must not hide a reachable second route."""
    pairing = make_pairing()
    connection = pairing.connection

    async def verify(_data, *, address):
        if address == FIRST:
            raise failure
        connection.enc_ctx = SimpleNamespace(coap_ctx=object(), uri=f"coap://{address}/")

    connection.do_pair_verify = AsyncMock(side_effect=verify)
    connection.subscribe_to = AsyncMock()
    pairing.subscriptions = {(1, 51)}
    availability = Mock()
    pairing.availability_listeners.add(availability)

    await pairing._ensure_connected()

    assert connection.do_pair_verify.await_args_list == [
        call(pairing.pairing_data, address=FIRST),
        call(pairing.pairing_data, address=SECOND),
    ]
    assert connection.address == SECOND
    assert pairing.is_connected
    connection.get_accessory_info.assert_awaited_once()
    connection.subscribe_to.assert_awaited_once_with([(1, 51)])
    availability.assert_called_once_with(True)
    assert pairing.connection_future is None


async def test_successful_address_is_reused_without_replaying_failed_route():
    pairing = make_pairing()
    pairing.connection.address = SECOND
    pairing.connection.do_pair_verify = AsyncMock()
    await pairing._ensure_connected()
    pairing.connection.do_pair_verify.assert_awaited_once_with(pairing.pairing_data, address=SECOND)
    assert pairing.connection.address == SECOND


async def test_exhausted_addresses_are_bounded_and_retried_on_next_poll():
    pairing = make_pairing()
    connection = pairing.connection
    connection.do_pair_verify = AsyncMock(side_effect=TimeoutError)
    for _ in range(2):
        with pytest.raises(AccessoryDisconnectedError):
            await pairing._ensure_connected()
        assert pairing.connection_future is None

    assert (
        connection.do_pair_verify.await_args_list
        == [
            call(pairing.pairing_data, address=FIRST),
            call(pairing.pairing_data, address=SECOND),
        ]
        * 2
    )
    connection.get_accessory_info.assert_not_awaited()


@pytest.mark.parametrize(
    "failure", [AuthenticationError("rejected"), IncorrectPairingIdError("wrong peer"), ValueError("bad TLV")]
)
async def test_non_transport_failure_does_not_try_other_addresses(failure):
    pairing = make_pairing()
    pairing.connection.do_pair_verify = AsyncMock(side_effect=failure)
    with pytest.raises(AccessoryDisconnectedError):
        await pairing._ensure_connected()
    pairing.connection.do_pair_verify.assert_awaited_once()
    pairing.connection.get_accessory_info.assert_not_awaited()
    assert pairing.connection.address == FIRST


async def test_authentication_error_after_timeout_stops_before_third_endpoint():
    connection = make_pairing().connection
    rejected = AuthenticationError("rejected")
    connection.do_pair_verify = AsyncMock(side_effect=[TimeoutError(), rejected, None])
    with pytest.raises(AccessoryDisconnectedError) as error:
        await connection.connect({}, [FIRST, SECOND, THIRD])
    assert error.value.__cause__ is rejected
    assert connection.do_pair_verify.await_count == 2
    connection.get_accessory_info.assert_not_awaited()


@pytest.mark.parametrize("empty_list", [False, True])
async def test_without_discovery_uses_saved_endpoint(empty_list, create_context):
    pairing = make_pairing()
    if empty_list:
        pairing.description.addresses = []
    else:
        pairing.description = None
    client = make_client()
    create_context.return_value = client
    await pairing._ensure_connected()
    create_context.assert_awaited_once()
    client.request.assert_called_once()
    assert client.request.call_args.args[0].get_request_uri() == f"coap://{FIRST}/2"
    assert pairing.connection.enc_ctx.uri == f"coap://{FIRST}/"
    assert pairing.connection.address == FIRST


async def test_connected_session_is_not_replaced():
    pairing = make_pairing()
    session = SimpleNamespace(coap_ctx=object())
    pairing.connection.enc_ctx = session
    pairing.connection.do_pair_verify = AsyncMock()
    await pairing._ensure_connected()
    await pairing.connection.connect({}, [SECOND])
    pairing.connection.do_pair_verify.assert_not_awaited()
    pairing.connection.get_accessory_info.assert_not_awaited()
    assert pairing.connection.enc_ctx is session


async def test_removed_endpoint_is_not_retried():
    pairing = make_pairing()
    pairing.description = description("2001:db8::2", port=7777)
    pairing.connection.do_pair_verify = AsyncMock()
    await pairing._ensure_connected()
    expected = "[2001:db8::2]:7777"
    pairing.connection.do_pair_verify.assert_awaited_once_with(pairing.pairing_data, address=expected)
    assert pairing.connection.address == expected


async def test_duplicate_addresses_are_attempted_once():
    pairing = make_pairing()
    pairing.description = description("2001:db8::2", "2001:db8::1", "2001:0db8::2", "192.0.2.3", "192.0.2.3")
    pairing.connection.do_pair_verify = AsyncMock(side_effect=TimeoutError)
    with pytest.raises(AccessoryDisconnectedError):
        await pairing._ensure_connected()
    assert pairing.connection.do_pair_verify.await_args_list == [
        call(pairing.pairing_data, address=target) for target in (FIRST, SECOND, THIRD)
    ]


async def test_existing_connection_api_works_without_address_list():
    connection = CoAPHomeKitConnection(None, "2001:db8::1", 5683)
    connection.do_pair_verify = AsyncMock()
    connection.get_accessory_info = AsyncMock()
    await connection.connect({})
    connection.do_pair_verify.assert_awaited_once_with({})


@pytest.fixture
def create_context():
    """Exercise the real verification loop with synthetic transport and session keys."""

    def session_keys(_data):
        yield [], []
        return None, lambda _salt, _info: bytes(32)

    with (
        patch(
            "aiohomekit.controller.coap.connection.Context.create_server_context", new_callable=AsyncMock
        ) as create,
        patch("aiohomekit.controller.coap.connection.get_session_keys", side_effect=session_keys),
    ):
        yield create


def make_client(failure=None):
    async def respond():
        if failure is not None:
            raise failure
        return Message(code=Code.CHANGED, payload=b"")

    client = Mock(shutdown=AsyncMock())
    client.request.side_effect = lambda _request: SimpleNamespace(response=respond())
    return client


@pytest.mark.parametrize("failure", [TimeoutError(), NetworkError("unreachable")])
@pytest.mark.parametrize(("host", "expected"), [("2001:db8::1", FIRST), ("192.0.2.3", THIRD)])
async def test_failed_pair_verify_context_is_closed_before_fallback(create_context, failure, host, expected):
    pairing = make_pairing(host)
    assert pairing.connection.address == expected
    first, second = make_client(failure), make_client()

    async def create(*_args, **_kwargs):
        if first.request.called:
            first.shutdown.assert_awaited_once()
            return second
        return first

    create_context.side_effect = create
    await pairing._ensure_connected()

    assert pairing.is_connected
    assert pairing.connection.enc_ctx.coap_ctx is second
    assert pairing.connection.enc_ctx.uri == f"coap://{SECOND}/"
    first.shutdown.assert_awaited_once()
    second.shutdown.assert_not_awaited()
    assert first.request.call_args.args[0].get_request_uri() == f"coap://{expected}/2"
    assert second.request.call_args.args[0].get_request_uri() == f"coap://{SECOND}/2"


async def test_cleanup_timeout_cannot_turn_rejection_into_fallback(create_context):
    pairing = make_pairing()
    client = make_client(AuthenticationError("rejected"))
    client.shutdown.side_effect = TimeoutError
    create_context.return_value = client
    with pytest.raises(AccessoryDisconnectedError):
        await pairing._ensure_connected()
    create_context.assert_awaited_once()
    client.shutdown.assert_awaited_once()
    pairing.connection.get_accessory_info.assert_not_awaited()


@pytest.mark.parametrize("latest", [SECOND, THIRD, FIRST])
async def test_discovery_during_context_creation_preserves_targets_and_preference(create_context, latest):
    pairing = make_pairing()
    first, second = make_client(TimeoutError()), make_client()

    async def create(*_args, **_kwargs):
        if first.request.called:
            return second
        pairing._async_description_update(description("2001:db8::2", "2001:db8::1"))
        if latest == THIRD:
            pairing._async_description_update(description("192.0.2.3"))
        elif latest == FIRST:
            # Even a change back to the original address is a newer preference.
            pairing._async_description_update(description("2001:db8::1", "2001:db8::2"))
        await asyncio.sleep(0)
        return first

    create_context.side_effect = create
    await pairing._ensure_connected()

    assert create_context.await_count == 2
    assert first.request.call_args.args[0].get_request_uri() == f"coap://{FIRST}/2"
    assert second.request.call_args.args[0].get_request_uri() == f"coap://{SECOND}/2"
    assert pairing.connection.enc_ctx.uri == f"coap://{SECOND}/"
    assert pairing.connection.address == latest
    second.shutdown.assert_not_awaited()


async def update_discovery(pairing, *updates):
    """Wait for exactly the tasks started by this group of advertisements."""
    before = set(_BACKGROUND_TASKS)
    for update in updates:
        pairing._async_description_update(update)
    await asyncio.gather(*(_BACKGROUND_TASKS - before))


async def test_promoting_active_fallback_keeps_session_until_port_changes(create_context):
    pairing = make_pairing()
    second = make_client()
    create_context.side_effect = [make_client(TimeoutError()), second]
    await pairing._ensure_connected()
    session = pairing.connection.enc_ctx

    await update_discovery(pairing, description("2001:db8::2"))
    second.shutdown.assert_not_awaited()
    assert pairing.connection.enc_ctx is session

    await update_discovery(pairing, description("2001:db8::2", port=7777))
    second.shutdown.assert_awaited_once()
    assert not pairing.is_connected


async def test_superseded_discovery_does_not_close_active_fallback(create_context):
    pairing = make_pairing()
    second = make_client()
    create_context.side_effect = [make_client(TimeoutError()), second]
    await pairing._ensure_connected()
    await update_discovery(pairing, description("192.0.2.3"), description("2001:db8::2"))
    second.shutdown.assert_not_awaited()
    assert pairing.is_connected


async def test_concurrent_callers_share_failover_sequence():
    pairing = make_pairing()
    entered = asyncio.Event()
    release = asyncio.Event()
    attempts = []

    async def verify(_data, *, address):
        attempts.append(address)
        if address == FIRST:
            entered.set()
            await release.wait()
            raise TimeoutError
        pairing.connection.enc_ctx = SimpleNamespace(coap_ctx=object())

    pairing.connection.do_pair_verify = AsyncMock(side_effect=verify)
    async with asyncio.timeout(2), asyncio.TaskGroup() as group:
        group.create_task(pairing._ensure_connected())
        await entered.wait()
        group.create_task(pairing._ensure_connected())
        await asyncio.sleep(0)
        release.set()
    assert attempts == [FIRST, SECOND]
    pairing.connection.get_accessory_info.assert_awaited_once()


async def test_cancellation_does_not_try_another_endpoint():
    connection = make_pairing().connection
    connection.do_pair_verify = AsyncMock(side_effect=asyncio.CancelledError)
    with pytest.raises(asyncio.CancelledError):
        await connection.connect({}, [FIRST, SECOND])
    connection.do_pair_verify.assert_awaited_once()
    connection.get_accessory_info.assert_not_awaited()


@pytest.mark.parametrize("failure", [TimeoutError(), NetworkError("lost session")])
async def test_accessory_info_failure_does_not_try_another_endpoint(failure):
    pairing = make_pairing()
    pairing.connection.do_pair_verify = AsyncMock()
    pairing.connection.get_accessory_info.side_effect = failure
    with pytest.raises(AccessoryDisconnectedError):
        await pairing._ensure_connected()
    pairing.connection.do_pair_verify.assert_awaited_once()
    pairing.connection.get_accessory_info.assert_awaited_once()


@pytest.mark.parametrize("connected", [True, False])
async def test_failed_characteristic_write_is_not_replayed(create_context, connected):
    pairing = make_pairing()
    connection = pairing.connection
    if connected:
        connection.enc_ctx = SimpleNamespace(coap_ctx=object())
    create_context.side_effect = [make_client(TimeoutError()), make_client()]
    connection.write_characteristics = AsyncMock(side_effect=AccessoryDisconnectedError("Request timeout"))
    with pytest.raises(AccessoryDisconnectedError):
        await pairing.put_characteristics([(1, 51, True)])
    connection.write_characteristics.assert_awaited_once_with([(1, 51, True)])
    assert create_context.await_count == (0 if connected else 2)
    assert connection.address == (FIRST if connected else SECOND)
