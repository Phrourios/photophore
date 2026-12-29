"""Additive telemetry contract: hub and SDK stay in step, old kinds untouched."""
from app import platform_store as store
from app import rollups
from sdk.photophore_sdk import contract

LEGACY_SENSOR_KINDS = ("scanner", "honeypot", "host", "dns", "ai-audit", "ext", "other")
LEGACY_EVENT_KINDS = (
    "scan.run", "scan.host", "scan.diff", "ai.exposure",
    "pot.hit", "pot.session", "pot.canary",
    "host.inventory", "host.exposure", "sensor.health",
    "ext.finding", "ext.clear",
)
LEGACY_KINDS_BY_SENSOR = {
    "scanner": ("scan.run", "scan.host", "scan.diff", "ai.exposure", "web.exposure", "sensor.health"),
    "honeypot": ("pot.hit", "pot.session", "pot.canary", "sensor.health"),
    "host": ("host.inventory", "host.exposure", "host.automation", "model.artifact", "sensor.health"),
    "dns": ("sensor.health",),
    "ai-audit": ("ai.exposure", "sensor.health"),
    "ext": ("ext.finding", "ext.clear", "sensor.health"),
    "other": ("sensor.health",),
}


def test_existing_kinds_keep_their_values_and_order():
    assert store.SENSOR_KINDS[:len(LEGACY_SENSOR_KINDS)] == LEGACY_SENSOR_KINDS
    assert store.EVENT_KINDS[:len(LEGACY_EVENT_KINDS)] == LEGACY_EVENT_KINDS
    for kind, kinds in LEGACY_KINDS_BY_SENSOR.items():
        assert store.KINDS_BY_SENSOR[kind] == kinds


def test_telemetry_kinds_are_additive_only():
    assert set(store.TELEMETRY_EVENT_KINDS) == set(contract.TELEMETRY_EVENTS)
    assert set(store.EVENT_KINDS) == (set(LEGACY_EVENT_KINDS) | set(store.TELEMETRY_EVENT_KINDS)
                                      | set(store.FLEET_EVENT_KINDS) | set(store.WEB_EVENT_KINDS)
                                      | set(store.EXPOSURE_EVENT_KINDS)
                                      | set(store.AI_ACTIVITY_EVENT_KINDS)
                                      | set(store.AUTOMATION_EVENT_KINDS)
                                      | set(store.MODEL_EVENT_KINDS))
    assert set(store.SENSOR_KINDS) == (set(LEGACY_SENSOR_KINDS) | set(contract.TELEMETRY_SENSORS)
                                       | set(contract.AI_ACTIVITY_KINDS_BY_SENSOR))


def test_hub_and_sdk_gate_match_for_each_sensor():
    for sensor in contract.TELEMETRY_SENSORS:
        assert contract.TELEMETRY_KINDS_BY_SENSOR[sensor] == store.KINDS_BY_SENSOR[sensor]


def test_site_ids_and_rollup_kinds_match_the_store():
    assert rollups.SITE_ID == store.SITE_ID
    assert set(rollups.ROLLUP_KINDS) == set(store.TELEMETRY_EVENT_KINDS)
    assert set(rollups.ROLLUP_KINDS) <= set(store.EVENT_KINDS)


def test_a_scanner_cannot_send_telemetry_kinds():
    assert set(store.KINDS_BY_SENSOR["scanner"]).isdisjoint(store.TELEMETRY_EVENT_KINDS)
    assert set(store.KINDS_BY_SENSOR["unifi"]) <= set(store.EVENT_KINDS)


def test_fleet_kinds_are_additive_and_match_the_sdk():
    """Fleet lane, 2026-12-14: one new kind and one new sensor kind; nothing else moves."""
    assert set(store.FLEET_EVENT_KINDS) == set(contract.FLEET_EVENTS)
    assert store.KINDS_BY_SENSOR[store.NODE_SENSOR_KIND] == contract.FLEET_KINDS_BY_SENSOR["node"]
    assert store.NODE_SENSOR_KIND not in store.SENSOR_KINDS


def test_exposure_kind_is_additive_and_matches_the_sdk():
    """Exposure lane, 2026-12-15: one state kind for gateway port forwards."""
    assert set(store.EXPOSURE_EVENT_KINDS) == set(contract.EXPOSURE_EVENTS) == {"net.portforward"}
    assert "net.portforward" not in rollups.ROLLUP_KINDS
    for sensor in ("unifi", "opnsense"):
        assert "net.portforward" in store.KINDS_BY_SENSOR[sensor]
    for sensor in ("scanner", "honeypot", "host", "ext", "dnswatch", "node"):
        assert "net.portforward" not in store.KINDS_BY_SENSOR[sensor]


def test_ai_activity_kinds_are_additive_and_only_for_their_sensor():
    """AI activity lane, 2026-12-21."""
    assert store.AI_ACTIVITY_EVENT_KINDS == contract.AI_ACTIVITY_EVENTS
    allowed = contract.AI_ACTIVITY_KINDS_BY_SENSOR["ai-activity"]
    assert store.KINDS_BY_SENSOR["ai-activity"] == allowed
    for sensor, kinds in store.KINDS_BY_SENSOR.items():
        if sensor != "ai-activity":
            assert set(kinds).isdisjoint(store.AI_ACTIVITY_EVENT_KINDS)


def test_model_artifact_kind_is_additive_and_only_for_the_host_sensor():
    """Model integrity lane, 2026-12-29: one event kind from the core host sensor."""
    assert store.MODEL_EVENT_KINDS == contract.MODEL_EVENTS == ("model.artifact",)
    assert "model.artifact" in store.KINDS_BY_SENSOR["host"]
    assert contract.MODEL_KINDS_BY_SENSOR == {"host": ("model.artifact",)}
    for sensor, kinds in store.KINDS_BY_SENSOR.items():
        if sensor != "host":
            assert "model.artifact" not in kinds
    assert "model.artifact" not in rollups.ROLLUP_KINDS
