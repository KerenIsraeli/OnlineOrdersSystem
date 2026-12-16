"""Purchasing component.

    python purchasing.py verify <input-file> <result-file>

The command line, the files, the result file, the log and the exit codes are
handled here. Your part is verify_message().
"""
import argparse
import os
import sys

import common_io as io
import security  # noqa: F401  (you will need it in verify_message)


def verify_message(envelope, found):
    """Section 8. Returns nothing when the order is accepted.

    envelope is the content of the input file, already parsed from JSON.
    found is a dict: put found["order_id"] = ... as soon as you know the order
    id, so that it appears in the result file and in the log even if the
    message is rejected later.

    When a check fails raise io.Reject with the code of section A.8. The
    checks and their order are in sections 8 and 11.
    The protection against replay (section 9 and A.9) is also yours: the list
    is kept in io.ACCEPTED_ORDERS_FILE, and io.read_json / io.write_json can
    read and write it.
    """
    raise NotImplementedError("verify_message")


def run_verify(args):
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
        verify_message(envelope, found)
    except io.Reject as exc:
        io.write_result(args.result_file, "REJECTED", found["order_id"], exc.reason)
        io.write_log("Purchasing", "verify", found["order_id"], "REJECTED", exc.reason)
        return 1
    io.write_result(args.result_file, "ACCEPTED", found["order_id"], "")
    io.write_log("Purchasing", "verify", found["order_id"], "ACCEPTED", "")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="purchasing.py")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("input_file")
    verify.add_argument("result_file")
    args = parser.parse_args(argv)
    try:
        return run_verify(args)
    except io.UsageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
