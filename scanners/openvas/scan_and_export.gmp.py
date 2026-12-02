# VulnOps - run a Greenbone/OpenVAS scan and export the XML report. Executed by gvm-script (gvm-tools),
# which injects the `gmp` connection and `args` objects.
#
#   docker compose -f compose.yaml -p greenbone-community-edition run --rm \
#     -v "$PWD/scanners/openvas:/scripts" -v "$PWD/inbox:/inbox" gvm-tools \
#     gvm-script --gmp-username admin --gmp-password "$GVM_PASSWORD" socket \
#     /scripts/scan_and_export.gmp.py lab-weekly "10.10.10.0/24,10.10.20.10" /inbox
#
# Built-in Greenbone object IDs (identical on every install):
FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
XML_FORMAT = "a994b278-1f62-11e1-96ac-406186ea4fc5"

import sys
import time
from datetime import datetime, timezone

from lxml import etree


def main(gmp, args):
    if len(args.script) < 4:
        print("usage: scan_and_export.gmp.py <name> <comma-separated hosts/CIDRs> <output dir>")
        sys.exit(2)
    name, hosts, out_dir = args.script[1], args.script[2], args.script[3]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    target_id = gmp.create_target(
        name=f"{name}-{stamp}", hosts=[h.strip() for h in hosts.split(",")], port_list_id=ALL_IANA_TCP
    ).get("id")
    task_id = gmp.create_task(
        name=f"{name}-{stamp}", config_id=FULL_AND_FAST, target_id=target_id, scanner_id=OPENVAS_SCANNER
    ).get("id")
    report_id = gmp.start_task(task_id).xpath("report_id/text()")[0]
    print(f"Started task {task_id}, report {report_id}")

    while True:
        task = gmp.get_task(task_id).find("task")
        status, progress = task.findtext("status"), task.findtext("progress")
        print(f"  {datetime.now():%H:%M:%S} {status} {progress}%")
        if status in ("Done", "Stopped", "Interrupted"):
            break
        time.sleep(60)
    if status != "Done":
        print(f"Scan ended with status {status}; exporting partial results")

    report = gmp.get_report(
        report_id,
        report_format_id=XML_FORMAT,
        filter_string="apply_overrides=1 levels=chml rows=-1 min_qod=70 first=1",
        ignore_pagination=True,
        details=True,
    )
    path = f"{out_dir}/openvas-{name}-{stamp}.xml"
    with open(path, "wb") as fh:
        fh.write(etree.tostring(report.find("report"), pretty_print=True))
    print(f"Saved {path}")


if __name__ == "__gmp__":
    main(gmp, args)  # noqa: F821 - provided by gvm-script
