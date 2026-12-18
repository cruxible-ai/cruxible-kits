"""Seed the camera-hub example fleet into the current workspace's Cruxible instance.

Run after `cruxible init` and installing iot-fleet 2.2.0 with its schema:

    cruxible python examples/camera-hub/seed_fleet.py

After running Batch 1 telemetry, pin the reviewed condition sign-off on cam-dock-02:

    cruxible python examples/camera-hub/seed_fleet.py --sign-off
"""

from __future__ import annotations

import sys

from cruxible_client import Cruxible, Ref
from schema import Asset, Baseline, CriticalityEnum, Firmware, Sensor, Site


def seed() -> None:
    with Cruxible.connect() as cx:
        with cx.tx(
            because="Commission the North Yard camera hub and thermal baselines."
        ) as tx:
            site = tx.put(Site(name="yard-north", title="North Yard", region="us-east"))
            camera = tx.put(
                Firmware(
                    name="cam-os-2.4.1",
                    vendor="Acme Vision",
                    version="2.4.1",
                    applies_to="CamPro-4K",
                    status="approved",
                )
            )
            hub = tx.put(
                Firmware(
                    name="hub-os-1.9.0",
                    vendor="Acme Vision",
                    version="1.9.0",
                    applies_to="EdgeHub-X2",
                    status="approved",
                )
            )
            # Centi-degrees Celsius. The gate camera sits in direct sun.
            devices: tuple[tuple[str, Ref[Firmware], CriticalityEnum, int], ...] = (
                ("hub-north-01", hub, "critical", 6500),
                ("cam-gate-01", camera, "high", 6000),
                ("cam-dock-02", camera, "high", 5500),
                ("cam-lot-03", camera, "medium", 5500),
            )
            for name, firmware, criticality, ceiling in devices:
                asset = tx.put(
                    Asset(
                        name=name,
                        site=site,
                        firmware=firmware,
                        criticality=criticality,
                        asset_type="edge_hub" if firmware == hub else "camera",
                        model="Acme EdgeHub-X2"
                        if firmware == hub
                        else "Acme CamPro-4K",
                    )
                )
                tx.put(
                    Sensor(
                        name=f"{name}-temp",
                        site=site,
                        measures="temperature",
                        mounted_on=asset,
                        firmware=firmware,
                    )
                )
                tx.put(
                    Baseline(
                        asset=asset,
                        metric="temperature",
                        low=500,
                        high=ceiling,
                        unit="centi-degC",
                        status="approved",
                    )
                )
        assert tx.receipt is not None
        print(
            f"North Yard (1 hub, 3 cameras, 4 sensors, 4 approved baselines): {tx.receipt.status}."
        )


def sign_off() -> None:
    """Pin the condition to the observed operating state and the approved ceiling."""
    with Cruxible.connect() as cx:
        dock = cx.get(Asset, "cam-dock-02")
        (baseline,) = [
            row
            for row in cx.list(Baseline, metric="temperature")
            if row.asset == Ref(Asset, "cam-dock-02")
        ]
        if (
            dock.operating_state != "normal"
            or baseline.status != "approved"
            or baseline.high != 5500
        ):
            raise SystemExit(
                "Run Batch 1 and verify the approved 55 °C ceiling before sign-off."
            )
        with cx.tx(
            because="Operating state normal within the approved 55 °C ceiling."
        ) as tx:
            tx.update(
                Ref(Asset, "cam-dock-02"),
                condition="healthy",
                based_on=[(dock, "operating_state"), (baseline, "high")],
            )
        assert tx.receipt is not None
        print(
            f"cam-dock-02 condition=healthy pinned to operating_state and baseline: {tx.receipt.status}."
        )


def main() -> None:
    if "--sign-off" in sys.argv[1:]:
        sign_off()
    else:
        seed()


if __name__ == "__main__":
    main()
