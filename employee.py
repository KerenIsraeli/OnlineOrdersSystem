"""Employee component.

    python employee.py create <input-file> <output-file> [--to S01]

The command line, the files and the exit codes are handled here.
Your part is create_message().
"""
import argparse
import sys

import common_io as io
import security  # noqa: F401  (you will need it in create_message)
from consts import *

def create_message(order, supervisor_id):
    """Section 6. Returns the envelope (a dict) that is written to the output file.

    order is the content of the input file. supervisor_id is the value of --to.
    What to do with an order that cannot be sent is your decision. If you
    raise io.UsageError, no file is written and the exit code is 2.
    """
    # Check order format
    if not isinstance(order, dict):
        raise io.UsageError("invalid order format")

    # Check required fields
    for field in ALL_FIELDS:
        if field not in order:
            raise io.UsageError("missing required field: " + field)

    # Check string fields
    for field in STR_FIELDS:
        if not isinstance(order[field], str):
            raise io.UsageError("invalid field type: " + field)

    # Check integer fields
    for field in INT_FIELDS:
        if type(order[field]) is not int:
            raise io.UsageError("invalid field type: " + field)

    # Check positive values
    if order[QUANTITY] <= 0 or order[PRICE] <= 0:
        raise io.UsageError("quantity and price must be positive")


    # TODO Part 6 - encryption

    EMPLOYEE_PRIVATE_KEY = security.load_private_key("employee", order[EMP_ID])
    if EMPLOYEE_PRIVATE_KEY is None:
        raise io.UsageError("UNKNOWN_EMPLOYEE")

    SUPERVISOR_PUBLIC_KEY = security.load_public_key("supervisor", supervisor_id)
    if SUPERVISOR_PUBLIC_KEY is None:
        raise io.UsageError("UNKNOWN_SUPERVISOR")

    employee_signature = security.sign(EMPLOYEE_PRIVATE_KEY, order)

    inner = {
        "order": order,
        "employee_signature": employee_signature
        }

    return security.seal(inner, SUPERVISOR_PUBLIC_KEY)

def main(argv=None):
    parser = argparse.ArgumentParser(prog = "employee.py")
    commands = parser.add_subparsers(dest = "command", required=True)
    create = commands.add_parser("create")
    create.add_argument("input_file")
    create.add_argument("output_file")
    create.add_argument("--to", default="S01")
    args = parser.parse_args(argv)
    try:
        try:
            order = io.read_json(args.input_file)
        except (OSError, ValueError) as exc:
            raise io.UsageError("cannot read the order file: %s" % exc)
        envelope = create_message(order, args.to)
    except (io.UsageError, io.Reject) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    io.write_json(args.output_file, envelope)
    order_id = order.get(ORDER_ID, "") if isinstance(order, dict) else ""
    io.write_log("Employee", "create", order_id if isinstance(order_id, str) else "", "CREATED", "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
