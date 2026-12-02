#!/usr/bin/env python3

import argparse
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
import tempfile


MAX_BYTES = 16 * 1024 * 1024
MAX_LINE = 8192
GROUPS = {"SEQ", "OPS", "WIN", "ECN", "U1", "IE", *(f"T{i}" for i in range(1, 8))}
GROUP_RE = re.compile(r"([A-Z][A-Z0-9]*)\(([^()]*)\)")
KEY_RE = re.compile(r"[A-Z][A-Z0-9]*")
HEX_RE = re.compile(r"[0-9A-Fa-f]{1,16}")
LITERAL_RE = re.compile(r"[A-Za-z0-9+]*")
COMPATIBILITY_RE = re.compile(r"This nmap-os-db is only valid for Nmap [0-9][0-9A-Za-z.]* and later")
OPTION_RE = re.compile(r"([A-Za-z0-9+]*)\[([^\[\]]+)\]")


def read_text(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"input exceeds {MAX_BYTES} bytes")
    return data.decode("utf-8-sig"), hashlib.sha256(data).hexdigest()


def parse_groups(text, allow_scan=False):
    groups = {}
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        match = GROUP_RE.match(text, position)
        if match is None:
            raise ValueError(f"malformed fingerprint near offset {position}")
        
        name, body = match.groups()
        if name not in GROUPS and not (allow_scan and name == "SCAN"):
            raise ValueError(f"unsupported IPv4 test group: {name}")
        
        if name in groups:
            raise ValueError(f"duplicate test group: {name}")
        
        fields = {}
        entries = body.split("%") if body else []
        if len(entries) > 64:
            raise ValueError(f"too many fields in {name}")
        
        for entry in entries:
            key, separator, value = entry.partition("=")

            if not separator or not KEY_RE.fullmatch(key) or len(value) > 512:
                raise ValueError(f"invalid field in {name}: {entry[:80]}")
            
            if key in fields:
                raise ValueError(f"duplicate field: {name}.{key}")
            
            if any(character.isspace() for character in value):
                raise ValueError(f"whitespace inside {name}.{key}")
            
            fields[key] = value

        groups[name] = fields
        position = match.end()
   
    if not groups:
        raise ValueError("no fingerprint tests found")
    
    if groups.get("SCAN", {}).get("E", "4") != "4":
        raise ValueError("only IPv4 fingerprints are supported")
    return groups


def expression_terms(expression, allow_options=False):
    if len(expression) > 512:
        raise ValueError("reference expression too long")
    terms = []
    start = 0
    depth = 0
    for index, character in enumerate(expression):
        if character == "[":
            if depth or not allow_options:
                raise ValueError("nested ranges only supported in TCP option fields")
            depth = 1

        elif character == "]":
            if not depth:
                raise ValueError("unbalanced option range")
            depth = 0

        elif character == "|" and not depth:
            terms.append(expression[start:index])
            start = index + 1

    if depth:
        raise ValueError("unbalanced option range")
    terms.append(expression[start:])
    for term in terms:
        if "[" in term:
            position = 0
            while "[" in term[position:]:
                match = OPTION_RE.match(term, position)
                
                if match is None:
                    raise ValueError(f"invalid TCP option expression: {term}")
                
                for inner in expression_terms(match[2]):
                    if not inner or (LITERAL_RE.fullmatch(inner) and not HEX_RE.fullmatch(inner)):
                        raise ValueError("TCP option ranges must contain numeric constraints")
                position = match.end()
            valid = bool(LITERAL_RE.fullmatch(term[position:]))

        elif term.startswith(("<", ">")):
            valid = bool(HEX_RE.fullmatch(term[1:]))

        elif "-" in term:
            ends = term.split("-")
            valid = len(ends) == 2 and all(HEX_RE.fullmatch(end) for end in ends)

            if valid:
                valid = int(ends[0], 16) <= int(ends[1], 16)

        else:
            valid = bool(LITERAL_RE.fullmatch(term))

        if not valid:
            raise ValueError(f"unsupported reference expression: {expression}")
        
    return terms


def option_matches(term, observed):
    position = 0
    offset = 0

    while "[" in term[position:]:
        part = OPTION_RE.match(term, position)
        prefix, expression = part.groups()

        if not observed.startswith(prefix, offset):
            return False
        offset += len(prefix)
        number = re.match(r"[0-9A-Fa-f]+", observed[offset:])

        if number is None or not matches(expression, number[0]):
            return False
        
        offset += number.end()
        position = part.end()
    return term[position:] == observed[offset:]


def matches(expression, observed, allow_options=False):
    terms = expression_terms(expression, allow_options=allow_options)
    numeric = int(observed, 16) if HEX_RE.fullmatch(observed) else None
    
    for term in terms:
        if "[" in term:
            matched = option_matches(term, observed)

        elif term.startswith(">"):
            matched = numeric is not None and numeric > int(term[1:], 16)

        elif term.startswith("<"):
            matched = numeric is not None and numeric < int(term[1:], 16)
            
        elif "-" in term:
            lower, upper = (int(value, 16) for value in term.split("-"))
            matched = numeric is not None and lower <= numeric <= upper

        else:
            matched = numeric == int(term, 16) if numeric is not None and HEX_RE.fullmatch(term) else observed == term

        if matched:
            return True
        
    return False


def parse_database(text):
    if len(text) > MAX_BYTES:
        raise ValueError("database too large")
    current = None
    weights = False
    for number, raw in enumerate(text.splitlines(), 1):
        if len(raw) > MAX_LINE:
            raise ValueError(f"line {number} exceeds {MAX_LINE} characters")
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("Fingerprint "):
            if current is not None:
                if not current["tests"]:
                    raise ValueError(f"fingerprint at line {current['line']} has no tests")
                yield current
            name = line.removeprefix("Fingerprint ").strip()
            if not name:
                raise ValueError(f"empty fingerprint name at line {number}")
            current = {"name": name, "line": number, "classes": [], "tests": {}, "unsupported_constraints": []}
            weights = False
        elif current is None:
            if COMPATIBILITY_RE.fullmatch(line):
                continue
            if line == "MatchPoints":
                weights = True
            elif weights:
                parse_groups(line)
            else:
                raise ValueError(f"unexpected database content at line {number}")
        elif line.startswith("Class "):
            parts = [part.strip() for part in line[6:].split("|")]
            if len(parts) != 4:
                raise ValueError(f"invalid Class at line {number}")
            item = dict(zip(("vendor", "family", "generation", "device_type"), parts))
            item["cpes"] = []
            current["classes"].append(item)
        elif line.startswith("CPE "):
            if not current["classes"]:
                raise ValueError(f"CPE without preceding Class at line {number}")
            parts = line[4:].split()
            if not parts or len(parts) > 2 or not parts[0].startswith("cpe:/") or (len(parts) == 2 and parts[1] != "auto"):
                raise ValueError(f"invalid CPE at line {number}")
            current["classes"][-1]["cpes"].append({"name": parts[0], "auto": len(parts) == 2})
        else:
            groups = parse_groups(line)
            if current["tests"].keys() & groups.keys():
                raise ValueError(f"duplicate test group at line {number}")
            for group, fields in groups.items():
                for field, value in fields.items():
                    try:
                        expression_terms(value, allow_options=group == "OPS" or field == "O")
                    except ValueError as error:
                        current["unsupported_constraints"].append({"field": f"{group}.{field}", "expression": value, "reason": str(error)})
            current["tests"].update(groups)
    if current is None:
        raise ValueError("database contains no reference fingerprints")
    if not current["tests"]:
        raise ValueError(f"fingerprint at line {current['line']} has no tests")
    yield current


def parse_subject(text):
    if len(text) > MAX_BYTES:
        raise ValueError("subject too large")
    blocks = []
    current = []
    for line in text.splitlines():
        if len(line) > MAX_LINE:
            raise ValueError("subject line too long")
        stripped = line.strip()
        if stripped.startswith("OS:"):
            current.append(stripped[3:])
        elif current:
            blocks.append("".join(current))
            current = []
    if current:
        blocks.append("".join(current))
    if len(blocks) > 1:
        raise ValueError("multiple subject blocks; supply one host/scan at a time")
    groups = parse_groups(blocks[0] if blocks else text.strip(), allow_scan=True)
    for name, fields in groups.items():
        if name != "SCAN" and any(not LITERAL_RE.fullmatch(value) for value in fields.values()):
            raise ValueError(f"subject {name} contains an expression instead of an observation")
    if not (groups.keys() & GROUPS):
        raise ValueError("subject contains no response tests")
    return groups


def compare(reference, subject):
    result = {"matched": [], "mismatched": [], "missing": [], "unsupported": [], "unconstrained": []}
    for group, fields in reference["tests"].items():
        for field, expression in fields.items():
            key = f"{group}.{field}"
            detail = {"field": key, "expected": expression}
            try:
                expression_terms(expression, allow_options=group == "OPS" or field == "O")
            except ValueError as error:
                detail["reason"] = str(error)
                result["unsupported"].append(detail)
                continue
            if field not in subject.get(group, {}):
                result["missing"].append(detail)
            else:
                observed = subject[group][field]
                detail["observed"] = observed
                matched = matches(expression, observed, allow_options=group == "OPS" or field == "O")
                result["matched" if matched else "mismatched"].append(detail)
    for group, fields in subject.items():
        if group != "SCAN":
            result["unconstrained"].extend(f"{group}.{field}" for field in fields if field not in reference["tests"].get(group, {}))
    if result["unsupported"]:
        status = "unsupported"
    elif result["mismatched"]:
        status = "mismatch"
    elif result["missing"] or not result["matched"]:
        status = "incomplete"
    else:
        status = "constraints_match"
    result["status"] = status
    result["scan"] = subject.get("SCAN", {})
    result["note"] = "Strict field comparison, not Nmap's weighted OS classifier or proof of runtime fidelity."
    return result


def hex_bounds(value, field):
    match = re.fullmatch(r"([0-9A-Fa-f]+)(?:-([0-9A-Fa-f]+))?", value or "")
    if not match:
        raise ValueError(f"{field} needs one hex value or range for automatic generation")
    low = int(match.group(1), 16)
    high = int(match.group(2), 16) if match.group(2) else low
    if high < low:
        raise ValueError(f"{field} has a reversed range")
    return low, high


def estimated_sequence_tests(rate, jitter):
    # Nmap sends six SYN probes about 100 ms apart; this estimates its SP/ISR measurements.
    differences = []
    for index in range(1, 6):
        forward = (100000 * rate + jitter[index] - jitter[index - 1]) & 0xffffffff
        differences.append(min(forward, (1 << 32) - forward))
    divisor = math.gcd(*differences)
    rates = [value * 10 for value in differences]
    mean = sum(rates) / len(rates)
    variance = sum((value - mean) ** 2 for value in rates) / len(rates)
    spread = math.sqrt(variance) / (divisor if divisor > 9 else 1)
    sp = 0 if spread <= 1 else round(8 * math.log2(spread))
    isr = 0 if mean < 1 else round(8 * math.log2(mean))
    return sp, isr


def generated_jitter(rate, sp_bounds):
    base_step = 100000 * rate
    if base_step >= 1 << 31:
        raise ValueError("SEQ.ISR is too high for LBR's current six-probe sequence generator")
    maximum = min((1 << 31) - 9, ((1 << 31) - base_step - 9) // 2)
    target = sum(sp_bounds) / 2

    def pattern(magnitude):
        return [0, magnitude + 1, -magnitude + 2, magnitude + 3, -magnitude + 5, magnitude + 8]

    low, high = 0, maximum
    while low < high:
        middle = (low + high) // 2
        observed, _ = estimated_sequence_tests(rate, pattern(middle))
        if observed < target:
            low = middle + 1
        else:
            high = middle
    choices = {0, maximum, low, max(0, low - 1)}
    best = min(choices, key=lambda value: (abs(estimated_sequence_tests(rate, pattern(value))[0] - target), value))
    observed, _ = estimated_sequence_tests(rate, pattern(best))
    if not sp_bounds[0] <= observed <= sp_bounds[1]:
        raise ValueError("SEQ.SP cannot be approximated by LBR's current six-probe sequence generator")
    return pattern(best)


def calibrate_jitter(bundle, scan_text):
    if not isinstance(bundle, dict):
        raise ValueError("profile must be a JSON object")
    reference = bundle.get("fingerprint", {})
    runtime = bundle.get("runtime", {})
    jitter = runtime.get("tcp_isn_jitter")
    if (not bundle.get("runtime_ready") or not isinstance(reference, dict) or not isinstance(runtime, dict)
            or not isinstance(reference.get("tests"), dict) or not isinstance(jitter, list)
            or len(jitter) != 6 or not all(type(value) is int and -(1 << 31) <= value < (1 << 31) for value in jitter)):
        raise ValueError("calibration needs a runtime-ready profile with six signed 32-bit jitter values")
    target_low, target_high = hex_bounds(reference["tests"].get("SEQ", {}).get("SP"), "SEQ.SP")
    lines = [line.strip()[3:] for line in scan_text.splitlines() if line.strip().startswith("OS:")]
    fingerprint = "".join(lines) if lines else scan_text.strip()
    sequence_groups = list(re.finditer(r"SEQ\([^()]*\)", fingerprint))
    if not sequence_groups or len(sequence_groups) > 8:
        raise ValueError("Nmap returned no usable SEQ fingerprint; verify the host is up and both open and closed TCP ports were scanned. Scan tail: " + scan_text[-500:].replace("\n", " "))
    observed = []
    for group in sequence_groups:
        fields = parse_groups(group[0])["SEQ"]
        if not HEX_RE.fullmatch(fields.get("SP", "")):
            raise ValueError("each SEQ observation needs a hexadecimal SP value")
        observed.append(int(fields["SP"], 16))
        for field, value in fields.items():
            expected = reference["tests"]["SEQ"].get(field)
            if field != "SP" and expected is not None and not matches(expected, value):
                raise ValueError(f"fix SEQ.{field} before SP calibration")
    if max(observed) - min(observed) > 8:
        raise ValueError("SEQ.SP varied too much between scan attempts; repeat on a stable path")
    first = sequence_groups[0]
    single = fingerprint[:first.end()] + re.sub(r"SEQ\([^()]*\)", "", fingerprint[first.end():])
    subject = parse_groups(single, allow_scan=True)
    if "SCAN" not in subject or not {"GCD", "ISR"} <= subject["SEQ"].keys() or not any(group in subject for group in ("OPS", "WIN", "ECN", "IE", "U1")):
        raise ValueError("calibration needs a complete Nmap OS fingerprint, not an SP-only fragment")
    result = compare(reference, subject)
    other = [item["field"] for item in result["mismatched"] if item["field"] != "SEQ.SP"]
    if other or result["unsupported"]:
        raise ValueError("fix other fingerprint mismatches before SP calibration: " + ", ".join(other or [item["field"] for item in result["unsupported"]]))
    measured = sorted(observed)[len(observed) // 2]
    if target_low <= measured <= target_high:
        return observed, jitter
    target = (target_low + target_high) / 2
    if abs(target - measured) > 24:
        raise ValueError("measured SP is too far from the reference for one calibration step")
    # shortcut: one scan estimates the next jitter value; rescan after reloading when timing shifts.
    factor = 2 ** ((target - measured) / 8)
    adjusted = [round(value * factor) for value in jitter]
    if adjusted == jitter or any(not -(1 << 31) <= value < (1 << 31) for value in adjusted):
        raise ValueError("calibrated jitter cannot be represented by the C runtime")
    runtime["tcp_isn_jitter"] = adjusted
    return observed, adjusted


def parse_scan_ports(text):
    if len(re.findall(r"^Nmap scan report for ", text, re.M)) != 1:
        raise ValueError("--scan must contain one Nmap host report")
    ports = {}
    for match in re.finditer(r"^\s*(\d{1,5})/(tcp|udp)\s+(open|closed|filtered)\b", text, re.M):
        number, transport, state = int(match[1]), match[2], match[3]
        if not 1 <= number <= 65535:
            raise ValueError("scan port must be 1..65535")
        key = (transport, number)
        if key in ports:
            raise ValueError(f"duplicate scan port: {transport}/{number}")
        ports[key] = {"transport": transport, "port": number, "state": state}
        if state == "open" and transport == "tcp":
            ports[key]["handler"] = "tcp_probe"
    if not ports:
        raise ValueError("--scan contains no explicit TCP/UDP port rows")
    return ports


def parse_port_rule(value):
    match = re.fullmatch(r"(tcp|udp)/([0-9]{1,5})=([a-z0-9_]+)", value)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise ValueError("--port must be TRANSPORT/NUMBER=HANDLER|closed|filtered")
    transport, number, selection = match[1], int(match[2]), match[3]
    rule = {"transport": transport, "port": number, "state": selection if selection in ("closed", "filtered") else "open"}
    if rule["state"] == "open":
        rule["handler"] = selection
    return rule


def parse_ntlm_version(value):
    match = re.fullmatch(r"([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,5})", value)
    if not match:
        raise ValueError("--ntlm-version must be MAJOR.MINOR.BUILD")
    major, minor, build = map(int, match.groups())
    if major > 255 or minor > 255 or build > 65535:
        raise ValueError("--ntlm-version values exceed C profile limits")
    return {"major": major, "minor": minor, "build": build}


def validate_port_rule(rule, host_type, ntlm_version):
    if rule["state"] != "open":
        return
    handler = rule.get("handler")
    transport = rule["transport"]
    if handler == "tcp_probe" and transport == "tcp":
        return
    windows = host_type in ("workstation", "server")
    if windows and transport == "tcp" and handler in ("rpc", "netbios_session", "smb", "rdp", "iis10_http"):
        if handler in ("netbios_session", "smb", "rdp") and ntlm_version is None:
            raise ValueError(f"{handler} requires --ntlm-version")
        return
    if windows and transport == "udp" and handler == "nbstat":
        return
    if host_type == "printer" and transport == "tcp" and handler in ("hp_http", "hp_pjl"):
        return
    raise ValueError(f"unsupported handler {handler!r} for {host_type} {transport}/{rule['port']}")


def generate_runtime(reference, open_port=8080, host_type=None, scan_ports=None, port_rules=(), ntlm_version=None):
    if reference["unsupported_constraints"]:
        raise ValueError("reference contains unsupported constraints; cannot generate a runnable profile")
    if not 1 <= open_port <= 65535:
        raise ValueError("open port must be 1..65535")
    tests = reference["tests"]
    seq = tests.get("SEQ", {})
    id_modes = [seq[key] for key in ("TI", "CI", "II") if key in seq]
    if not id_modes or any(mode != id_modes[0] for mode in id_modes) or id_modes[0] not in ("I", "BI", "Z"):
        raise ValueError("SEQ.TI/CI/II require one supported shared IP ID mode (I, BI, or Z)")
    isr_low, isr_high = hex_bounds(seq.get("ISR"), "SEQ.ISR")
    sp_bounds = hex_bounds(seq.get("SP"), "SEQ.SP")
    if isr_high > 320:
        raise ValueError("SEQ.ISR exceeds LBR's supported ISN rate range")
    rate = round(2 ** ((isr_low + isr_high) / 16) / 1000000)
    if not 1 <= rate <= 1000000:
        raise ValueError("SEQ.ISR needs an ISN rate outside LBR's current 1..1000000 per-us range")
    jitter = generated_jitter(rate, sp_bounds)
    ts = seq.get("TS")
    if ts in ("0", "U"):
        tick = 1000000
    elif ts == "1":
        tick = 500000
    elif ts == "7":
        tick = 10000
    elif ts == "8":
        tick = 5000
    elif ts == "A":
        tick = 1000
    else:
        low, high = hex_bounds(ts, "SEQ.TS")
        if low != high:
            raise ValueError("SEQ.TS range needs a selected clock rate")
        if low > 20:
            raise ValueError("SEQ.TS exceeds LBR's supported timestamp tick range")
        tick = round(1000000 / 2 ** low)
    if not 1 <= tick <= 1000000:
        raise ValueError("SEQ.TS needs a timestamp tick outside LBR's range")
    u1 = tests.get("U1", {})
    if u1.get("R") == "N":
        quote = 28
    else:
        low, high = hex_bounds(u1.get("IPL"), "U1.IPL")
        quote = round((low + high) / 2) - 28
        if not 28 <= quote <= 548:
            raise ValueError("U1.IPL needs a UDP quote outside LBR's 28..548 range")
    if host_type is None:
        classes = reference.get("classes", [])
        first = classes[0] if classes else {}
        device_type = first.get("device_type", "").lower()
        if "print" in device_type:
            host_type = "printer"
        elif "server" in reference["name"].lower():
            host_type = "server"
        elif "specialized" in device_type or first.get("family", "").lower() == "embedded":
            host_type = "device"
        else:
            host_type = "workstation"
    if ntlm_version is not None and host_type not in ("workstation", "server"):
        raise ValueError("--ntlm-version requires a workstation or server host type")
    probe_port = 1 if open_port != 1 else 2
    probe_state = "filtered" if tests.get("T5", {}).get("R") == "N" else "closed"
    if scan_ports is None:
        ports = {("tcp", open_port): {"transport": "tcp", "port": open_port, "state": "open", "handler": "tcp_probe"}}
    else:
        ports = dict(scan_ports)
    if not any(rule["transport"] == "tcp" and rule["state"] != "open" for rule in ports.values()):
        while ("tcp", probe_port) in ports:
            probe_port += 1
        ports[("tcp", probe_port)] = {"transport": "tcp", "port": probe_port, "state": probe_state}
    explicit = set()
    for value in port_rules:
        rule = parse_port_rule(value)
        key = (rule["transport"], rule["port"])
        if key in explicit:
            raise ValueError(f"duplicate --port override: {key[0]}/{key[1]}")
        explicit.add(key)
        if scan_ports is None and rule["state"] == "open" and ("tcp", open_port) in ports and key != ("tcp", open_port):
            del ports[("tcp", open_port)]
        ports[key] = rule
    for rule in ports.values():
        validate_port_rule(rule, host_type, ntlm_version)
    if len(ports) > 32:
        raise ValueError("generated profile exceeds LBR's 32-port rule limit")
    if not any(rule["transport"] == "tcp" and rule["state"] == "open" for rule in ports.values()):
        raise ValueError("generated profile needs at least one open TCP port for OS probes")
    runtime = {
        "host_type": host_type,
        "tcp_isn_rate_per_us": rate,
        "tcp_isn_jitter": jitter,
        "tcp_timestamp_tick_us": tick,
        "udp_quote_bytes": quote,
        "ports": list(ports.values()),
    }
    if ntlm_version is not None:
        runtime["ntlm_version"] = ntlm_version
    return runtime


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    
    for command in ("list", "import", "compare", "generate", "calibrate"):
        sub = subcommands.add_parser(command)
        if command == "calibrate":
            sub.add_argument("--profile", required=True, type=Path, help="runtime-ready profile JSON")
            source = sub.add_mutually_exclusive_group(required=True)
            source.add_argument("--subject", type=Path, help="one Nmap -O scan containing OS: fingerprint lines; use - for stdin")
            source.add_argument("--target", help="IPv4 lab decoy to scan with local Nmap")
            sub.add_argument("--in-place", action="store_true", help="atomically update the profile JSON")
            continue
        sub.add_argument("--db", required=True, type=Path, help="local IPv4 nmap-os-db")
        
        if command == "list":
            sub.add_argument("--contains", default="", help="case-insensitive name substring")
       
        else:
            sub.add_argument("--name", required=True, help="exact Fingerprint description")
            sub.add_argument("--line", type=int, help="disambiguate duplicate descriptions by source line")
       
        if command == "compare":
            sub.add_argument("--subject", required=True, type=Path, help="one raw or OS:-wrapped IPv4 subject")
        if command in ("import", "generate"):
            sub.add_argument("--open-port", type=int, default=8080, help="generic TCP probe port (default: 8080)")
            sub.add_argument("--host-type", choices=("workstation", "server", "printer", "device"), help="override inferred inventory type")
            sub.add_argument("--scan", type=Path, help="one Nmap text scan; observed open TCP ports use tcp_probe until overridden")
            sub.add_argument("--port", action="append", default=[], help="override one port as tcp/80=iis10_http or tcp/23=closed")
            sub.add_argument("--ntlm-version", help="measured or known MAJOR.MINOR.BUILD for SMB/NetBIOS/RDP")
        if command == "import":
            sub.add_argument("--reference-only", action="store_true", help="export raw reference without a runtime block")
    args = parser.parse_args(argv)
   
    try:
        if args.command == "calibrate":
            bundle = json.loads(read_text(args.profile)[0])
            if args.target:
                if not isinstance(bundle, dict) or not isinstance(bundle.get("runtime"), dict):
                    raise ValueError("calibration needs a runtime-ready profile JSON object")
                target = ipaddress.IPv4Address(args.target)
                if target.is_global or target.is_multicast or target.is_unspecified or target.is_loopback:
                    raise ValueError("target must be an IPv4 lab address")
                ports = bundle.get("runtime", {}).get("ports", [])
                if (not isinstance(ports, list) or any(not isinstance(item, dict)
                        or type(item.get("port")) is not int or not 1 <= item["port"] <= 65535 for item in ports)):
                    raise ValueError("profile runtime ports must have valid port numbers")
                open_ports = [item["port"] for item in ports if item.get("transport") == "tcp" and item.get("state") == "open"]
                if not open_ports:
                    raise ValueError("profile needs an open TCP port for Nmap OS detection")
                closed_ports = [item["port"] for item in ports if item.get("transport") == "tcp" and item.get("state") == "closed"]
                configured_ports = {item["port"] for item in ports if item.get("transport") == "tcp"}
                closed_port = closed_ports[0] if closed_ports else next(port for port in range(1, 65536) if port not in configured_ports)
                scan_ports = ",".join(str(port) for port in dict.fromkeys([closed_port, *open_ports]))
                command = ["nmap", "-n", "-O", "--osscan-guess", "-p", scan_ports, str(target)]
                scan = subprocess.run(command, capture_output=True, text=True, check=False, timeout=120)
                if scan.returncode:
                    raise ValueError(f"Nmap failed: {scan.stderr.strip() or scan.stdout[-500:]}")
                if "0 hosts up" in scan.stdout or "Host seems down" in scan.stdout:
                    raise ValueError(f"{target} is unreachable from this scanner; run Nmap from a host with a route to the decoy, such as PLC-LAB, then pass its output with --subject")
                scan_text = scan.stdout + "\n" + scan.stderr
            else:
                scan_text = sys.stdin.read(MAX_BYTES + 1) if args.subject == Path("-") else read_text(args.subject)[0]
                if len(scan_text.encode("utf-8")) > MAX_BYTES:
                    raise ValueError(f"input exceeds {MAX_BYTES} bytes")
            observed, adjusted = calibrate_jitter(bundle, scan_text)
            rendered = json.dumps(bundle, indent=2) + "\n"
            if args.in_place:
                temporary = None
                try:
                    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.profile.parent, prefix=args.profile.name + ".", suffix=".tmp", delete=False) as stream:
                        temporary = Path(stream.name)
                        stream.write(rendered)
                    os.chmod(temporary, stat.S_IMODE(args.profile.stat().st_mode))
                    os.replace(temporary, args.profile)
                finally:
                    if temporary is not None and temporary.exists():
                        temporary.unlink()
                print(f"calibrated {args.profile}: observed SP {','.join(f'{value:X}' for value in observed)}; jitter {adjusted}")
            else:
                print(rendered, end="")
            return 0
        text, digest = read_text(args.db)
        entries = parse_database(text)
        
        if args.command == "list":
            output = [{"name": item["name"], "line": item["line"], "classes": item["classes"], "unsupported_constraints": len(item["unsupported_constraints"])} for item in entries if args.contains.casefold() in item["name"].casefold()]
            code = 0
        else:
            selected = [item for item in entries if item["name"] == args.name and (args.line is None or item["line"] == args.line)]
            if len(selected) != 1:
                raise ValueError(f"expected one reference, found {len(selected)}; use list and --line for duplicate names")
           
            source = {"path": str(args.db), "sha256": digest, "line": selected[0]["line"]}
            source["database_compatibility"] = [line.strip() for line in text.splitlines() if COMPATIBILITY_RE.fullmatch(line.strip())]
            
            if args.command == "import" and args.reference_only:
                output = {"format": "lbr-nmap-reference-v1", "runtime_ready": False, "source": source, "fingerprint": selected[0]}
                code = 0
            elif args.command in ("import", "generate"):
                scan_ports = parse_scan_ports(read_text(args.scan)[0]) if args.scan else None
                ntlm_version = parse_ntlm_version(args.ntlm_version) if args.ntlm_version else None
                runtime = generate_runtime(selected[0], args.open_port, args.host_type, scan_ports, args.port, ntlm_version)
                output = {
                    "format": "lbr-nmap-reference-v1",
                    "runtime_ready": True,
                    "source": source,
                    "fingerprint": selected[0],
                    "runtime": runtime,
                }
                code = 0
            else:
                subject_text, subject_digest = read_text(args.subject)
                output = compare(selected[0], parse_subject(subject_text))
                output.update({"reference": source, "name": selected[0]["name"], "subject_sha256": subject_digest})
                code = {"constraints_match": 0, "mismatch": 1, "incomplete": 2, "unsupported": 2}[output["status"]]
                
        print(json.dumps(output, indent=2))
        return code
    except (OSError, UnicodeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"nmap_profile: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
