"""Run as root only in the disposable pre-cutover QEMU guest."""
import json
import sqlite3
import subprocess
import tarfile
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15)


def main():
    assert Path("/etc/hostname").read_text().strip() == "dcnmc-physical-qualification"
    links = json.loads(run("ip", "-j", "link", "show"))
    assert not any(row["ifname"].startswith("enx") for row in links), links
    assert run("ip", "-4", "route", "show", "default") == ""
    run("systemctl", "stop", "dcnmc", "dcnmc-diagnostics")
    with tarfile.open("/opt/dcnmc/rehearsal.tgz") as payload:
        payload.extractall("/", filter="data")
    for name, snapshot in json.loads(Path("/opt/dcnmc/rehearsal-check.json").read_text()).items():
        with sqlite3.connect(f"file:/var/lib/dcnmc/{name}?mode=ro", uri=True) as restored:
            assert restored.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            for table, count in snapshot["rows"].items():
                query = 'SELECT count(*) FROM "' + table.replace('"', '""') + '"'
                assert restored.execute(query).fetchone()[0] == count, table
            print(f"Restored {name}: integrity ok; {len(snapshot['rows'])} matching table counts.", flush=True)
    run("dnsmasq", "--test")
    run("nft", "-c", "-f", "/etc/nftables.conf")
    run("nft", "-f", "/etc/nftables.conf")
    run("systemctl", "daemon-reload")
    try:
        run("systemctl", "restart", "dnsmasq", "dcnmc", "dcnmc-vsock")
    except subprocess.CalledProcessError:
        print(run("ip", "-4", "-br", "address", "show"), flush=True)
        print(run("journalctl", "--no-pager", "-u", "dcnmc-vsock", "-n", "16"), flush=True)
        raise
    print("READY: isolated management, database restore and policy configuration verified.", flush=True)


if __name__ == "__main__":
    main()
