import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from aiohomekit.controller.coap.pairing import CoAPPairing
from aiohomekit.model.categories import Categories
from aiohomekit.model.feature_flags import FeatureFlags
from aiohomekit.model.status_flags import StatusFlags
from aiohomekit.zeroconf import HomeKitService

PAIRED_ADDRESS = "fd00::1"
OTHER_ADDRESS = "fd00::2"
PORT = 5683


def _description(address: str, addresses: list[str] | None = None, port: int = PORT) -> HomeKitService:
    return HomeKitService(
        name="Thread Accessory",
        id="00:11:22:33:44:55",
        model="Model",
        feature_flags=FeatureFlags(0),
        status_flags=StatusFlags(0),
        config_num=2,
        state_num=1,
        category=Categories.AIR_PURIFIER,
        protocol_version="1.1",
        type="_hap._udp.local.",
        address=address,
        addresses=addresses or [address],
        port=port,
    )


@pytest.fixture
def pairing() -> CoAPPairing:
    """A freshly created pairing, as returned by finish_pairing()."""
    controller = MagicMock()
    controller._char_cache.get_map.return_value = None
    pairing = CoAPPairing(
        controller,
        {
            "AccessoryPairingID": "00:11:22:33:44:55",
            "AccessoryIP": PAIRED_ADDRESS,
            "AccessoryPort": PORT,
            "Connection": "CoAP",
        },
    )
    pairing.connection.reconnect_soon = AsyncMock()
    pairing._process_config_changed = AsyncMock()
    return pairing


async def _announce(pairing: CoAPPairing, description: HomeKitService) -> None:
    pairing._async_description_update(description)
    await asyncio.sleep(0)


async def test_first_announcement_with_same_endpoint_keeps_session(pairing: CoAPPairing):
    """Right after pair setup the accessory re-announces itself (sf=1 -> 0).

    The pairing has no description yet, so this used to be treated as a
    rediscovery and the CoAP session was shut down while the accessory
    database was being read (aiocoap LibraryShutdown).
    """
    assert pairing.description is None

    await _announce(pairing, _description(PAIRED_ADDRESS))

    pairing.connection.reconnect_soon.assert_not_awaited()
    assert pairing.connection.address == f"[{PAIRED_ADDRESS}]:{PORT}"


async def test_session_address_still_announced_keeps_session(pairing: CoAPPairing):
    """Thread accessories announce several addresses; the preferred one may change."""
    await _announce(pairing, _description(OTHER_ADDRESS, [OTHER_ADDRESS, PAIRED_ADDRESS]))

    pairing.connection.reconnect_soon.assert_not_awaited()
    assert pairing.connection.address == f"[{PAIRED_ADDRESS}]:{PORT}"


async def test_changed_address_reconnects(pairing: CoAPPairing):
    await _announce(pairing, _description(OTHER_ADDRESS))

    pairing.connection.reconnect_soon.assert_awaited_once()
    assert pairing.connection.address == f"[{OTHER_ADDRESS}]:{PORT}"


async def test_changed_port_reconnects(pairing: CoAPPairing):
    await _announce(pairing, _description(PAIRED_ADDRESS, port=PORT + 1))

    pairing.connection.reconnect_soon.assert_awaited_once()
    assert pairing.connection.address == f"[{PAIRED_ADDRESS}]:{PORT + 1}"
