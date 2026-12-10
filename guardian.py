"""
guardian.py - Autonomous Network Guardian
Part 1 WATCH (Week 14): 4 checks, parallel polling, CSV log.
Part 2 HEAL  (Week 15): ditambahkan di bagian yang ditandai ">> Part 2".

Semua nilai policy dibaca dari desired_state.yaml, semua perangkat dari inventory.yaml.
Jalankan:  python3 guardian.py      (hentikan dengan Ctrl+C)
"""
import csv
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import yaml
from netmiko import ConnectHandler

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "desired_state.yaml"
INVENTORY_FILE = BASE_DIR / "inventory.yaml"
PLAYBOOK = "deploy_golden.yaml"          # dipakai Part 2 (Week 15)
MAX_WORKERS = 7                          # logbook Q1: ubah sementara ke 1

# grup inventory -> peran perangkat
ROLE_BY_GROUP = {"routers": "router", "switches": "switch"}

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]


# ======================================================================
# Load data
# ======================================================================
def load_policy():
    with open(STATE_FILE) as f:
        return yaml.safe_load(f)


def load_devices():
    """Baca inventory.yaml -> list perangkat (name, role, ip, login).
    Variabel digabung: all.vars -> group vars -> host vars."""
    with open(INVENTORY_FILE) as f:
        inv = yaml.safe_load(f)
    root = inv["all"]
    all_vars = root.get("vars", {}) or {}
    devices = []
    for group, gdata in (root.get("children") or {}).items():
        role = ROLE_BY_GROUP.get(group)
        if role is None:
            continue
        gdata = gdata or {}
        group_vars = gdata.get("vars", {}) or {}
        for name, hvars in (gdata.get("hosts") or {}).items():
            v = {**all_vars, **group_vars, **(hvars or {})}
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": v["ansible_host"],
                    "username": v["ansible_user"],
                    "password": v["ansible_password"],
                    "secret": v.get("ansible_become_password", v["ansible_password"]),
                    "timeout": 10,
                },
            })
    return devices


# ======================================================================
# Four checks  ->  dict(code, item, expected, actual, status)
# ======================================================================
def result(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": "COMPLIANT" if ok else "DRIFT"}


def check_hostname(name, prompt, policy):
    expected = f"{name}-{policy['npm_xyz']}"
    actual = prompt.strip().rstrip("#>").strip()
    ok = actual == expected
    return result("GS-01", "hostname", expected,
                  actual if ok else f"renamed to {actual}", ok)


def check_syslog(logging_out, policy):
    expected_ip = policy["syslog_server"]
    hosts = re.findall(r"^logging host (\S+)", logging_out, re.M)
    ok = expected_ip in hosts
    if ok:
        actual = "present"
    elif hosts:
        actual = f"missing (found {', '.join(hosts)})"
    else:
        actual = "missing"
    return result("GS-02", "syslog", f"logging host {expected_ip}", actual, ok)


def check_loopback(brief_out, intf_cfg, policy):
    lo = policy["router_policy"]["loopback"]
    expected = f"up, {lo['ip']} {lo['mask']}, {lo['description']}"
    line = re.search(rf"^{re.escape(lo['name'])}\s+(\S+)\s+\S+\s+\S+\s+(.+?)\s+(\S+)\s*$",
                     brief_out, re.M)
    if not line or "Invalid input" in intf_cfg:
        return result("GS-03", lo["name"], expected, "missing", False)

    problems = []
    if line.group(2).strip() != "up":                 # "administratively down" / "down"
        problems.append("shutdown" if "administratively" in line.group(2) else line.group(2))
    ip = re.search(r"^\s*ip address (\S+) (\S+)", intf_cfg, re.M)
    if not ip:
        problems.append("ip missing")
    elif (ip.group(1), ip.group(2)) != (lo["ip"], lo["mask"]):
        problems.append(f"ip {ip.group(1)} {ip.group(2)}")
    desc = re.search(r"^\s*description (.+)$", intf_cfg, re.M)
    desc = desc.group(1).strip() if desc else None
    if desc != lo["description"]:
        problems.append(f"description {desc}" if desc else "description missing")

    ok = not problems
    return result("GS-03", lo["name"], expected, "OK" if ok else "; ".join(problems), ok)


def check_vlan(vlan_out, policy):
    vl = policy["switch_policy"]["vlan"]
    vlans = dict(re.findall(r"^(\d+)\s+(\S+)", vlan_out, re.M))
    actual_name = vlans.get(str(vl["id"]))
    ok = actual_name == vl["name"]
    if ok:
        actual = actual_name
    elif actual_name is None:
        actual = "missing"
    else:
        actual = f"renamed to {actual_name}"
    return result("GS-04", f"VLAN {vl['id']}", vl["name"], actual, ok)


# ======================================================================
# Polling (satu sesi SSH per perangkat, semua paralel)
# ======================================================================
def poll_device(dev, policy):
    """Tidak boleh raise: error dikembalikan sebagai UNREACHABLE."""
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            if not conn.check_enable_mode():
                conn.enable()
            prompt = conn.find_prompt()
            logging_out = conn.send_command("show running-config | include ^logging host")
            checks = [check_hostname(dev["name"], prompt, policy),
                      check_syslog(logging_out, policy)]
            if dev["role"] == "router":
                lo_name = policy["router_policy"]["loopback"]["name"]
                brief = conn.send_command("show ip interface brief")
                cfg = conn.send_command(f"show running-config interface {lo_name}")
                checks.append(check_loopback(brief, cfg, policy))
            else:
                checks.append(check_vlan(conn.send_command("show vlan brief"), policy))
        return {"device": dev["name"], "checks": checks, "error": None}
    except Exception as e:                                   # unreachable / timeout / auth
        return {"device": dev["name"], "checks": [], "error": f"{type(e).__name__}: {e}"}


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        return list(pool.map(lambda d: poll_device(d, policy), devices))


# ======================================================================
# Output: terminal + CSV
# ======================================================================
def print_results(results):
    for r in results:
        if r["error"]:
            first_line = r["error"].splitlines()[0]
            print(f"  [UNREACHABLE] {r['device']}: {first_line}")
            continue
        for c in r["checks"]:
            if c["status"] == "COMPLIANT":
                print(f"  [OK] {r['device']} {c['code']} {c['item']}")
            else:
                print(f"  [DRIFT] {r['device']} {c['code']} {c['item']}: "
                      f"expected {c['expected']}, actual {c['actual']}")


def init_csv(path):
    if not path.exists():
        with open(path, "w", newline="") as f:
            csv.writer(f).writerow(CSV_COLUMNS)


def write_csv(path, timestamp, cycle, results, actions):
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        for r in results:
            if r["error"]:
                w.writerow([timestamp, cycle, r["device"], "-", "ssh", "reachable",
                            "unreachable", "UNREACHABLE", "NONE"])
                continue
            for c in r["checks"]:
                action = actions.get((r["device"], c["code"]), "NONE")
                w.writerow([timestamp, cycle, r["device"], c["code"], c["item"],
                            c["expected"], c["actual"], c["status"], action])


# ======================================================================
# Main loop
# ======================================================================
def main():
    policy = load_policy()
    devices = load_devices()
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    csv_path = BASE_DIR / f"monitoring_log_{xyz}.csv"
    init_csv(csv_path)

    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")

    cycle = 0
    try:
        while True:
            cycle += 1
            start = time.time()
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] === cycle {cycle} ===")

            results = poll_all(devices, policy)
            elapsed = time.time() - start
            print_results(results)
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")

            # >> Part 2 HEAL goes here (Week 15):
            #    open incident, run PLAYBOOK --limit <drifted>, escalate, verify.
            actions = {}          # Week 14: belum ada aksi, semua NONE

            write_csv(csv_path, timestamp, cycle, results, actions)
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n[GUARDIAN-{xyz}] stopped after {cycle} cycle(s). Log: {csv_path.name}")


if __name__ == "__main__":
    main()
