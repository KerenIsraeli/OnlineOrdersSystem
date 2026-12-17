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
from consts import ACCEPTED, CREATED_AT, EMP_ID, ORDER_ID, ITEM, STR_FIELDS, INT_FIELDS, QUANTITY, PRICE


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
    # Extract the order from the envelope.
    # The exact extraction depends on the envelope structure.

    # Check that all required fields exist
    for field in ALL_FIELDS:
        if field not in order: raise io.Reject("FORMAT_INVALID")

    # Check string fields.
    for field in STR_FIELDS:
        if not isinstance(order[field], str): raise io.Reject("FORMAT_INVALID")

    # Check integer fields.
    for field in INT_FIELDS:
        if type(order[field]) is not int: raise io.Reject("FORMAT_INVALID")

    # Check positive values.
    if order[QUANTITY] <= 0 or order[PRICE] <= 0: raise io.Reject("DATA_ORDER_INVALID")

    # TODO order verification, step 8


def run_verify(args):
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    found = {ORDER_ID: ""}
    try:
        try:
            envelope = io.read_json(args.input_file)
        except OSError as exc:
            raise io.UsageError("cannot read the input file: %s" % exc)
        except ValueError:
            raise io.Reject("INVALID_FORMAT")
        verify_message(envelope, found)
    except io.Reject as exc:
        io.write_result(args.result_file, "REJECTED", found[ORDER_ID], exc.reason)
        io.write_log("Purchasing", ACT_VERIFY, found[ORDER_ID], "REJECTED", exc.reason)
        return 1
    io.write_result(args.result_file, ACCEPTED, found[ORDER_ID], "")
    io.write_log("Purchasing", ACT_VERIFY, found[ORDER_ID], "ACCEPTED", "")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="purchasing.py")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(ACT_VERIFY)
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
