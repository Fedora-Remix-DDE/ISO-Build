#!/usr/bin/python3
"""Run the VM requests through the packaged Fedora engine without a VM or block devices.

PYTHONPATH must contain the installer checkout's tests and extracted libexec
directory. The storage fixture disables device discovery and disk commits.
"""
from pathlib import Path
import runpy

from planning import add_existing, simulation, verify_review
from anaconda45 import settings_services
from dde_session.settings import check_password

guest = runpy.run_path(str(Path(__file__).with_name("vm-guest.py")))


def exercise(scenario):
    efi = scenario.startswith("uefi-")
    label = {"uefi-preserve": "gpt", "bios-mbr-ext4": "msdos"}.get(scenario)
    capacity = guest["disk_bytes"](scenario)
    with simulation(efi, label, capacity=capacity, serial="FDDESMOKE") as (service, planner):
        if scenario == "uefi-preserve":
            add_existing(service.storage, [("efi", 600, "/boot/efi"), ("ext4", 8191, "/home")])
        elif scenario == "bios-mbr-ext4":
            add_existing(service.storage, [("ext4", 2560, "/boot")])

        catalog = planner.scan()
        disk = service.storage.disks[0]
        # Only adapt the paths presented to the guest. Leave the planner's
        # disk paths, identifiers, serial, device types and sizes intact.
        devices = [dict(d, path="/dev/vda" + d["name"].removeprefix(disk.name)) for d in catalog["devices"]]
        request = guest["live_request"](scenario, dict(catalog, devices=devices))
        warnings = []
        with settings_services(["en_US.UTF-8"]) as config:
            config.choices()
            result = config.configure(request["settings"], True, warnings)
            assert result["rootLocked"] and result["users"][0]["admin"]
            if request["layout"]["encrypt"]:
                check_password("", request["layout"]["passphrase"], "luks", warnings)
        model, preserved = planner.plan(catalog, request["layout"], warnings)
        guest["verify_preview"](scenario, model, disk.name)
        verify_review(service, planner, model)
        table = service.storage.disks[0].format.label_type
        assert table == (label or "gpt"), (scenario, table)
        if scenario == "uefi-preserve":
            assert {model["mounts"][p] for p in ("/boot/efi", "/home")} <= set(preserved)
        print(scenario, table, sorted(model["mounts"]), "verified")


if __name__ == "__main__":
    scenarios = guest["SCENARIOS"]
    assert len(scenarios) == 9
    for name in sorted(scenarios):
        exercise(name)
