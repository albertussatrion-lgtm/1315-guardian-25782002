"""guardian.py - Autonomous Network Guardian (Part 1 Watch + Part 2 Heal, Verify, Report)."""
import csv
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import yaml
from netmiko import ConnectHandler

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = BASE_DIR / "desired_state.yaml"
INVENTORY_FILE = BASE_DIR / "inventory.yaml"
PLAYBOOK = "deploy_golden.yaml"
MAX_WORKERS = 7
ANSIBLE_TIMEOUT = 300

ROLE_BY_GROUP = {"routers": "router", "switches": "switch"}

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]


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
    if line.group(2).strip() != "up":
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
    except Exception as e:
        return {"device": dev["name"], "checks": [], "error": f"{type(e).__name__}: {e}"}


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        return list(pool.map(lambda d: poll_device(d, policy), devices))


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


def run_ansible(hosts):
    cmd = ["ansible-playbook", "-i", INVENTORY_FILE.name, PLAYBOOK, "--limit", ",".join(hosts)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=ANSIBLE_TIMEOUT, cwd=BASE_DIR)
    except subprocess.TimeoutExpired:
        return cmd, -1, f"timeout after {ANSIBLE_TIMEOUT}s"
    except FileNotFoundError as e:
        return cmd, -1, str(e)
    if "PLAY RECAP" in p.stdout:
        recap = "PLAY RECAP" + p.stdout.split("PLAY RECAP")[-1]
    else:
        recap = (p.stderr or p.stdout).strip()
    return cmd, p.returncode, recap.strip()


def report_path(xyz):
    return BASE_DIR / f"incident_report_{xyz}.md"


def report(xyz, text):
    path = report_path(xyz)
    if not path.exists():
        path.write_text(f"# Incident Report - GUARDIAN-{xyz}\n\nPT. Nusantara Koneksi - "
                        f"Autonomous Network Guardian on NAC-{xyz}\n")
    with open(path, "a") as f:
        f.write(text)


def last_incident_id(xyz):
    path = report_path(xyz)
    if not path.exists():
        return 0
    ids = re.findall(r"^## Incident #(\d+)", path.read_text(), re.M)
    return max(map(int, ids), default=0)


def heal_cycle(state, results, now, cycle, policy):
    """Part 2: open incident, heal (max N), escalate, verify. Returns CSV actions."""
    xyz = policy["npm_xyz"]
    max_attempts = policy["guardian"]["max_heal_attempts"]
    actions = {}
    drift = [(r["device"], c) for r in results if not r["error"]
             for c in r["checks"] if c["status"] == "DRIFT"]
    unreachable = [r["device"] for r in results if r["error"]]
    inc = state.get("incident")

    if drift:
        hosts = sorted({dev for dev, _ in drift})
        if inc is None:
            state["last_id"] += 1
            inc = state["incident"] = {"id": state["last_id"], "start": now, "attempts": 0,
                                       "escalated": False, "keys": set()}
            rows = "".join(f"| {d} | {c['code']} | {c['item']} | {c['expected']} | {c['actual']} |\n"
                           for d, c in drift)
            report(xyz, f"\n## Incident #{inc['id']} - detected {now:%Y-%m-%d %H:%M:%S} (cycle {cycle})\n\n"
                        f"| Device | Code | Item | Expected | Actual |\n|---|---|---|---|---|\n{rows}")
        inc["keys"].update((d, c["code"]) for d, c in drift)

        if inc["attempts"] < max_attempts:
            inc["attempts"] += 1
            print(f"  [AUTO-HEAL] attempt {inc['attempts']}/{max_attempts}: {PLAYBOOK} --limit {','.join(hosts)}")
            cmd, rc, recap = run_ansible(hosts)
            for line in recap.splitlines():
                print(f"    {line}")
            print(f"    exit code {rc}")
            report(xyz, f"\n### Remediation attempt {inc['attempts']} ({datetime.now():%H:%M:%S})\n\n"
                        f"`{' '.join(cmd)}` -> exit {rc}\n\n```\n{recap}\n```\n")
            action = "TRIGGER_ANSIBLE"
        else:
            print(f"  [ESCALATE] auto-heal limit reached ({max_attempts} attempts), waiting for a human")
            if not inc["escalated"]:
                inc["escalated"] = True
                report(xyz, f"\n### Escalation ({now:%Y-%m-%d %H:%M:%S})\n\n"
                            f"Still drifting after {max_attempts} remediation attempts on "
                            f"{', '.join(hosts)}. Auto-heal stopped, waiting for a human.\n")
            action = "ESCALATE_HUMAN"
        for d, c in drift:
            actions[(d, c["code"])] = action

    elif inc is not None:
        if unreachable:
            print(f"  [WAIT] incident #{inc['id']} stays open: {', '.join(unreachable)} unreachable")
        else:
            ttr = int((now - inc["start"]).total_seconds())
            print(f"  [RECOVERED] incident #{inc['id']} closed, time to recover {ttr}s")
            report(xyz, f"\n### Verified recovered ({now:%H:%M:%S}, cycle {cycle})\n\n"
                        f"Time to recover: {ttr} s after {inc['attempts']} attempt(s).\n")
            for key in inc["keys"]:
                actions[key] = "VERIFIED_RECOVERED"
            state["incident"] = None

    if unreachable:
        print(f"  [INFO] {', '.join(unreachable)} unreachable: logged, never healed")
    return actions


def main():
    policy = load_policy()
    devices = load_devices()
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    csv_path = BASE_DIR / f"monitoring_log_{xyz}.csv"
    init_csv(csv_path)

    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")

    state = {"incident": None, "last_id": last_incident_id(xyz)}
    cycle = 0
    try:
        while True:
            cycle += 1
            start = time.time()
            now = datetime.now()
            timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] === cycle {cycle} ===")

            results = poll_all(devices, policy)
            elapsed = time.time() - start
            print_results(results)
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")

            actions = heal_cycle(state, results, now, cycle, policy)

            write_csv(csv_path, timestamp, cycle, results, actions)
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n[GUARDIAN-{xyz}] stopped after {cycle} cycle(s). Log: {csv_path.name}")


if __name__ == "__main__":
    main()
