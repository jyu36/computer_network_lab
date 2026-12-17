"""Export and compile table-0 MAC forwarding snapshots, without importing FaVe."""
import copy
import hashlib
import json
import re
from .forwarding_tables import parse_flow_dump, parse_port_dump
from .topology import NetworkConfiguration, host_mac_address


SCHEMA = "netplumber-mac-snapshot-v1"


def make_snapshot(configuration, flows, ports, blocked, metadata=None):
    data = copy.deepcopy(configuration.data)
    data["host_switches"] = [configuration.attachments[h][0] for h in configuration.host_names]
    data["host_ports"] = [configuration.attachments[h][1] for h in configuration.host_names]
    return {"schema": SCHEMA, "configuration": data,
            "blocked_hosts": sorted(blocked), "flows": flows, "ports": ports,
            "metadata": metadata or {}}


def snapshot_digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def mac_bits(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("Only exact 48-bit MAC matches are supported: " + value)
    return format(int(value.replace(":", ""), 16), "048b")


def match_bits(matches):
    bits = ["x" * 48, "x" * 48]
    ingress = None
    seen = set()
    for key, value in matches.items():
        key = {"eth_src": "dl_src", "eth_dst": "dl_dst"}.get(key, key)
        if key in seen:
            raise ValueError("Duplicate/aliased match field: " + key)
        seen.add(key)
        if key == "in_port" and value and value.isdecimal():
            ingress = int(value)
        elif key in ("dl_src", "dl_dst") and value:
            bits[0 if key == "dl_src" else 1] = mac_bits(value)
        else:
            raise ValueError("Unsupported match field: %s=%s" % (key, value))
    return ingress, "".join(bits)


def overlaps(a, b):
    return all(x == y or x == "x" or y == "x" for x, y in zip(a, b))


def compile_snapshot(snapshot):
    if snapshot.get("schema") != SCHEMA:
        raise ValueError("Unknown snapshot schema")
    cfg = NetworkConfiguration(snapshot["configuration"])
    blocked = set(snapshot["blocked_hosts"])
    if not blocked <= set(cfg.host_names):
        raise ValueError("Policy references unknown hosts")
    states = {sw: parse_port_dump(snapshot["ports"][sw]) for sw in cfg.switch_names}
    topology = {sw: {} for sw in cfg.switch_names}
    for h, (sw, port) in cfg.attachments.items():
        topology[sw][port] = ("host", h)
    for a, pa, b, pb in cfg.links:
        topology[a][pa] = ("switch", b, pb)
        topology[b][pb] = ("switch", a, pa)
    # Missing live-port evidence must never be interpreted as a disconnected host.
    def flags(sw, port):
        state = states[sw].get(port, {})
        if not {"config", "state"} <= state.keys():
            raise ValueError("Missing live port state for %s:%d" % (sw, port))
        tokens = set(re.findall(r"[A-Z_]+", state["config"] + " " + state["state"]))
        if tokens - {"LIVE", "PORT_DOWN", "LINK_DOWN", "NO_RECV", "NO_FWD", "NO_FLOOD", "NO_PACKET_IN"}:
            raise ValueError("Unsupported port flags: " + str(tokens))
        return tokens
    for sw, ports in topology.items():
        for port in ports:
            flags(sw, port)
    def receives(sw, port):
        return not flags(sw, port) & {"PORT_DOWN", "LINK_DOWN", "NO_RECV"}
    def sends(sw, port):
        return not flags(sw, port) & {"PORT_DOWN", "LINK_DOWN", "NO_FWD"}

    number = 0
    def fresh():
        nonlocal number
        number += 1
        return number
    inputs = {(sw, port): fresh() for sw in cfg.switch_names for port in topology[sw]}
    source_ports = {h: fresh() for h in cfg.host_names}
    sink_ports = {h: fresh() for h in cfg.host_names}
    unknown_port = fresh()
    links = []
    for h, point in cfg.attachments.items():
        if receives(*point):
            links.append([source_ports[h], inputs[point]])
    tables, rule_map, unknown_actions = [], [], []
    for sw in cfg.switch_names:
        rules = []
        for rule in parse_flow_dump(snapshot["flows"][sw]):
            if rule["table"] != 0:
                raise ValueError("Only table 0 is supported")
            if any(re.search(r"(?:^|,)\s*" + timeout + r"=(?!0(?:,|$))", rule["raw"].split("actions=")[0])
                   for timeout in ("idle_timeout", "hard_timeout")):
                raise ValueError("Expiring flows need a time-aware model")
            ingress, vector = match_bits(rule["matches"])
            rules.append(dict(rule, ingress=ingress, vector=vector))
        for port in topology[sw]:
            tid = len(tables) + 1
            outputs = {egress: fresh() for egress in topology[sw]}
            unknown_output = fresh()
            links.append([unknown_output, unknown_port])
            for egress, output in outputs.items():
                if not sends(sw, egress):
                    continue
                peer = topology[sw][egress]
                if peer[0] == "host":
                    links.append([output, sink_ports[peer[1]]])
                elif receives(peer[1], peer[2]):
                    links.append([output, inputs[(peer[1], peer[2])]])
            selected = sorted((r for r in rules if r["ingress"] in (None, port)),
                              key=lambda r: -r["priority"])
            for i, rule in enumerate(selected):
                if any(rule["priority"] == other["priority"] and overlaps(rule["vector"], other["vector"])
                       for other in selected[:i]):
                    raise ValueError("Overlapping equal-priority rules at %s:%d" % (sw, port))
            compiled = []
            for index, rule in enumerate(selected, 1):
                action = rule["actions"].strip()
                out = []
                unknown_kinds = []
                if action.lower() not in ("", "drop"):
                    numeric = re.fullmatch(r"(?:output:)?(\d+)", action)
                    named = action.upper().removeprefix("OUTPUT:")
                    if named == "IN_PORT":
                        out = [outputs[port]] if sends(sw, port) else []
                    elif named in {"FLOOD", "ALL"}:
                        out = [output for egress, output in outputs.items()
                               if egress != port and sends(sw, egress)
                               and (named == "ALL" or "NO_FLOOD" not in flags(sw, egress))]
                        extra_ports = [p for p in states[sw] if p not in topology[sw] and sends(sw, p)
                                       and (named == "ALL" or "NO_FLOOD" not in flags(sw, p))]
                        if extra_ports:
                            out.append(unknown_output)
                            unknown_kinds.append("unmapped_port")
                    elif numeric and int(numeric[1]) in outputs:
                        egress = int(numeric[1])
                        # Ordinary physical output back to ingress is suppressed by OVS.
                        if egress != port and sends(sw, egress):
                            out = [outputs[egress]]
                    elif numeric and int(numeric[1]) < 65280 and int(numeric[1]) not in states[sw]:
                        # An absent physical OpenFlow port cannot deliver a packet.
                        out = []
                    else:
                        # Controller decisions, LOCAL and unknown actions need more information.
                        out = [unknown_output]
                        kind = ("controller" if re.fullmatch(r"(?:output:)?CONTROLLER(?::\d+)?", action, re.I)
                                or action == "output:4294967293" else "unsupported_action")
                        unknown_kinds.append(kind)
                        unknown_actions.append({"switch": sw, "in_port": port, "action": action, "kind": kind})
                if not receives(sw, port):
                    continue
                compiled.append([tid, index, [inputs[(sw, port)]], out, rule["vector"], None, None])
                rule_map.append({"table": tid, "index": index, "switch": sw,
                                 "in_port": port, "priority": rule["priority"], "raw": rule["raw"],
                                 "unknown_kinds": unknown_kinds})
            tables.append({"id": tid, "ports": [inputs[(sw, port)], unknown_output] + list(outputs.values()),
                           "rules": compiled})
    queries = []
    for src in cfg.host_names:
        for dst in cfg.host_names:
            if src == dst:
                continue
            queries.append({"source": src, "destination": dst,
                            "header": mac_bits(host_mac_address(src)) + mac_bits(host_mac_address(dst)),
                            "source_port": source_ports[src],
                            "expected_delivery": cfg.hosts_connected(src, dst) and dst not in blocked})
    return {"header_bytes": 12, "tables": tables, "links": links,
            "sink_ports": sink_ports, "unknown_port": unknown_port,
            "queries": queries, "rule_map": rule_map, "unknown_actions": unknown_actions,
            "snapshot_sha256": snapshot_digest(snapshot)}


def classify(query, delivered, unresolved):
    destination = query["destination"]
    unexpected = set(delivered) - {destination}
    if unexpected or (destination in delivered and not query["expected_delivery"]):
        return "FAIL"
    if unresolved:
        return "INCONCLUSIVE"
    return "PASS" if (destination in delivered) == query["expected_delivery"] else "FAIL"
