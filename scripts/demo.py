#!/usr/bin/env python3
"""Exercise live and controlled-clock shaping with independent UDP receivers."""

import argparse
import contextlib
import json
import subprocess
import time
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "configs/v1.json"
SLOWER = ROOT / "configs/v1-slower.json"
FRAMES = ROOT / "fixtures/traffic-v1.hex"
CHANGE = ROOT / "fixtures/change-v1.hex"
SCENARIO = ROOT / "fixtures/pause-reload-v1.json"
HTTP = build_opener(ProxyHandler({}))


def save(path, payload):
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def invoke(argv, out, name):
    with (out / f"{name}.json").open("w", encoding="utf-8") as stdout:
        with (out / f"{name}.stderr").open("w", encoding="utf-8") as stderr:
            subprocess.run(argv, cwd=ROOT, stdout=stdout, stderr=stderr, timeout=20, check=True)
    return out / f"{name}.json"


@contextlib.contextmanager
def process(argv, out, name):
    with (out / f"{name}.json").open("w", encoding="utf-8") as stdout:
        with (out / f"{name}.stderr").open("w", encoding="utf-8") as stderr:
            child = subprocess.Popen(argv, cwd=ROOT, stdout=stdout, stderr=stderr)
            try:
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(4)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(4)


def poll(predicate, name, timeout=6):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = predicate()
        if result is not None:
            return result
        time.sleep(0.01)
    raise RuntimeError(f"timed out waiting for {name}")


def wait_ready(ready, child):
    def ready_address():
        require(child.poll() is None, f"process exited before {ready.name}: {child.returncode}")
        return load(ready) if ready.exists() else None

    return poll(ready_address, ready.name)


def request(root, path, method="GET", payload=None, generation=None):
    headers = {"X-Fairlink-Control": "1"}
    if generation:
        headers["If-Match"] = json.dumps(str(generation))
    if payload is not None:
        headers["Content-Type"] = "application/json"
    with HTTP.open(Request(root + path, headers=headers, data=payload, method=method), timeout=2) as response:
        body = response.read()
        return json.loads(body) if body else None


def await_traffic(root, counter, amount):
    def ready_snapshot():
        snapshot = request(root, "/v1/status")
        packets = snapshot["totals"][counter]["packets"]
        require(packets <= amount, f"{counter} exceeded {amount} packets: {packets}")
        return snapshot if packets == amount else None

    return poll(ready_snapshot, f"{counter}={amount}")


def probe_command(probe, out):
    return [
        probe, "-listen", "127.0.0.1:0", "-expect", "11", "-events", "20",
        "-timeout", "12s", "-ready-file", out / "probe-ready.json", "-frames", out / "received-v1.hex",
    ]


def check_report(report, label):
    require(report["expected"] == {"packets": 11, "bytes": 6169}, f"{label} unexpected volume")
    require(report["expected"] == report["observed"] == report["matched"], f"{label} volume diverged")
    require(not report["discrepancies"], f"{label} mismatched receives")
    require({entry["class"] for entry in report["class_shares"]} == {"bulk", "signal", "voice"},
            f"{label} requires all three classes")


def live_demo(fairlink, probe, out):
    out.mkdir()
    with process(probe_command(probe, out), out, "probe") as receiver:
        address = wait_ready(out / "probe-ready.json", receiver)["address"]
        command = [
            fairlink, "serve", "-config", CONFIG, "-ingress", "127.0.0.1:0",
            "-http", "127.0.0.1:0", "-egress", address, "-ready-file", out / "service-ready.json",
            "-final-status", out / "shutdown.json",
        ]
        with process(command, out, "service") as service:
            endpoints = wait_ready(out / "service-ready.json", service)
            root = "http://" + endpoints["http"]
            save(out / "empty.json", request(root, "/v1/status"))
            request(root, "/v1/pause", method="POST")

            first = invoke([fairlink, "inject", "-to", endpoints["ingress"], "-frames", FRAMES], out, "injection")
            require(load(first)["written"] == 12, "initial traffic was not written")
            at_congestion = await_traffic(root, "received", 12)
            save(out / "congested.json", at_congestion)
            require(at_congestion["totals"]["dropped"]["evicted-head"]["packets"] == 2, "missing expected head evictions")
            require(at_congestion["backlog"]["packets"] == 10, "backlog should reflect the two evictions")

            reloaded = request(root, "/v1/config", "PUT", SLOWER.read_bytes(), generation=1)
            require(reloaded["generation"] == 2, "configuration did not activate")
            check = request(root, "/v1/classify?flow=mixed&mark=14")
            require(check["match"]["class"]["name"] == "voice", "live rule replacement did not take effect")
            invoke([fairlink, "inject", "-to", endpoints["ingress"], "-frames", CHANGE], out, "injection-new")
            paused = await_traffic(root, "received", 13)
            save(out / "paused.json", paused)
            require(paused["paused"] and paused["totals"]["sent"]["packets"] == 0, "pause released traffic")

            request(root, "/v1/resume", method="POST")
            require(receiver.wait(10) == 0, "independent probe did not finish successfully")
            final = await_traffic(root, "sent", 11)
            save(out / "status.json", final)
            require(final["generation"] == 2 and final["backlog"]["packets"] == 0, "live backlog did not drain")
            save(out / "history.json", request(root, "/v1/events?after=0&limit=100"))
            service.terminate()
            require(service.wait(5) == 0, "live service did not shut down cleanly")

    output = invoke([fairlink, "verify", "-history", out / "history.json", "-probe", out / "probe.json"], out, "comparison")
    report = load(output)
    check_report(report, "live")
    require(report["receive_span_ns"] >= 250_000_000, "live pacing span was too short")
    for prefix, snapshot in [("before", "empty.json"), ("after", "status.json")]:
        invoke([fairlink, "checkpoint", "-status", out / snapshot, "-run", "live-demo",
                "-write", out / f"{prefix}-v2.json"], out, f"save-{prefix}")
    window_path = invoke([fairlink, "checkpoint", "-before", out / "before-v2.json",
                          "-after", out / "after-v2.json"], out, "window")
    window = load(window_path)
    require(window["identity_confirmed"] and window["instance"] != "", "v2 window lost instance identity")
    require(window["traffic"]["sent"]["packets"] == 11, "v2 window counted the wrong traffic")
    demonstrate_legacy_grouping(fairlink, out, window["instance"])
    return report


def demonstrate_legacy_grouping(fairlink, out, live_instance):
    """Historical v1 samples still window via explicit grouping, marked uncertain."""
    # Emulate a checkpoint produced before instance identity existed: strip the
    # version 2 envelope down to the historical v1 shape.
    source = load(out / "before-v2.json")
    legacy_v1 = {"version": 1, "run": source["run"], "snapshot": source["snapshot"]}
    save(out / "before-legacy.json", legacy_v1)

    ungrouped = subprocess.run(
        [fairlink, "checkpoint", "-before", out / "before-legacy.json", "-after", out / "after-v2.json"],
        cwd=ROOT, capture_output=True, text=True, timeout=20, check=False)
    require(ungrouped.returncode != 0 and "instance identity unknown" in ungrouped.stderr,
            "identity-unknown pairing was accepted without an explicit group")
    grouped_path = invoke([
        fairlink, "checkpoint", "-before", out / "before-legacy.json",
        "-after", out / "after-v2.json", "-group", "live-demo",
    ], out, "window-legacy-group")
    grouped = load(grouped_path)
    require(not grouped["identity_confirmed"] and grouped["identity_note"] != "",
            "grouped legacy window did not declare its uncertainty")
    require(grouped["instance"] == live_instance, "grouped window dropped the one known instance")

    upgraded_path = out / "before-upgraded.json"
    invoke([fairlink, "checkpoint", "-convert", out / "before-legacy.json",
            "-write", upgraded_path], out, "upgrade")
    upgraded = load(upgraded_path)
    require(upgraded["version"] == 2 and upgraded.get("instance", "") == "",
            "legacy upgrade must stay explicitly identity-unknown")


def manual_demo(fairlink, probe, out):
    out.mkdir()
    combined = out / "combined-v1.hex"
    with combined.open("wb") as destination:
        destination.write(FRAMES.read_bytes())
        destination.write(CHANGE.read_bytes().split(b"\n", 1)[1])
    with process(probe_command(probe, out), out, "probe") as receiver:
        address = wait_ready(out / "probe-ready.json", receiver)["address"]
        report = invoke([
            fairlink, "replay", "-config", CONFIG, "-frames", combined, "-scenario", SCENARIO,
            "-replacement", f"slower={SLOWER}", "-to", address,
        ], out, "replay")
        require(receiver.wait(10) == 0, "manual replay probe did not finish")
    replay = load(report)
    require(replay["actions"][6]["outcomes"] == {"paused": 1}, "manual pause did not hold work")
    require(replay["final"]["generation"] == 2 and replay["final"]["backlog"]["packets"] == 0,
            "manual replay did not activate replacement and drain")
    output = invoke([fairlink, "verify", "-replay", report, "-probe", out / "probe.json"], out, "comparison")
    result = load(output)
    check_report(result, "manual")
    require(result["send_span_ns"] > 3_000_000_000, "manual schedule omitted the virtual pause")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "bin")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True)
    fairlink = args.bin.resolve() / "fairlink"
    probe = args.bin.resolve() / "fairlink-probe"
    live = live_demo(fairlink, probe, out / "live")
    manual = manual_demo(fairlink, probe, out / "manual")
    summary = {"live": live, "manual": manual}
    save(out / "summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
