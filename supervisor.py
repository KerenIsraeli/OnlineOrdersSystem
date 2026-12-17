"""Supervisor component.

    python supervisor.py approve <input-file> <output-file> <result-file> --id S01
    python supervisor.py reject <input-file> <result-file> --id S01

The command line, the files, the result file, the log and the exit codes are
handled here. Your part is approve_message().
"""
import argparse
import os
import sys

import common_io as io
import security  # noqa: F401  (you will need it in approve_message)
from consts import ORDER_ID


def approve_message(envelope, supervisor_id, found):
    """Section 7. Returns the envelope (a dict) for the Purchasing department.

    envelope is the content of the input file, already parsed from JSON.
    supervisor_id is the value of --id.
    found is a dict: put found["order_id"] = ... as soon as you know the order
    id, so that it appears in the result file and in the log even if the
    message is rejected later.

    When a check fails raise io.Reject with the code of section A.8. The
    checks and their order are in sections 7 and 11.
    io.UsageError is available here too: it ends the command with exit
    code 2 and writes no file.
    """
    raise NotImplementedError("approve_message")


def run_approve(args):
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    found = {"order_id": ""}
    try:
        try:
            envelope = io.read_json(args.input_file)
        except OSError as exc:
            raise io.UsageError("cannot read the input file: %s" % exc)
        except ValueError:
            raise io.Reject("INVALID_FORMAT")
        outgoing = approve_message(envelope, args.id, found)
    except io.Reject as exc:
        if os.path.isfile(args.output_file):
            os.remove(args.output_file)  # a file left by an earlier run must not pass for an approval
        io.write_result(args.result_file, "REJECTED", found[ORDER_ID], exc.reason)
        io.write_log("Supervisor", "approve", found[ORDER_ID], "REJECTED", exc.reason)
        return 1
    io.write_json(args.output_file, outgoing)
    io.write_result(args.result_file, "APPROVED", found[ORDER_ID], "")
    io.write_log("Supervisor", "approve", found[ORDER_ID], "APPROVED", "")
    return 0


def run_reject(args):
    # Section A.7: reject runs no checks and creates no file for transfer.
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    io.write_result(args.result_file, "REJECTED", "", "")
    io.write_log("Supervisor", "reject", "", "REJECTED", "")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="supervisor.py")
    commands = parser.add_subparsers(dest="command", required=True)
    approve = commands.add_parser("approve")
    approve.add_argument("input_file")
    approve.add_argument("output_file")
    approve.add_argument("result_file")
    approve.add_argument("--id", required=True)
    reject = commands.add_parser("reject")
    reject.add_argument("input_file")
    reject.add_argument("result_file")
    reject.add_argument("--id", required=True)
    args = parser.parse_args(argv)
    try:
        return run_approve(args) if args.command == "approve" else run_reject(args)
    except io.UsageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
