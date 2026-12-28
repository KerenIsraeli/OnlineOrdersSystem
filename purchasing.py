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
from consts import *

ACCEPTED_ORDERS_FILENAME = "accepted_orders"
ORDER = "order"
EMP_SIGNATURE = "employee_signature"
APPROVAL = "approval"
DECISION = "decision"
SUPERVISOR_SIGNATURE = "supervisor_signature"
APPROVED_AT = "approved_at"
REQUIRED_MSG_FIELDS = {ORDER, EMP_SIGNATURE, APPROVAL, SUPERVISOR_SIGNATURE}
APPROVAL_FIELDS = {DECISION, SUPERVISOR_ID, APPROVED_AT}

def verify_message_decodable(envelope) -> dict:
    """Verify given file content can be decoded into a valid dictionary.
    If so we'll return it, and otherwise we'll throw the decoding error."""
    purchasing_key = security.load_private_key(ROLE_PURCHASING, None)

    if purchasing_key is None:
        raise io.Reject(ERR_DEC_FAILED)

    return security.open_envelope(envelope, purchasing_key)

def verify_message_order_fields(order, found: dict):
    """Verify the order itself, validity and existence of all fields"""
    # Now store the order id in the found values dictionary to be used outside
    if isinstance(order.get(ORDER_ID), str):
        found[ORDER_ID] = order[ORDER_ID]

    # Now verify all the required fields inside an order do exist, and that their types are
    # also valid
    for field in ALL_FIELDS:
        if field not in order:
            raise io.Reject(ERR_INV_FORMAT)

    for field in STR_FIELDS:
        if not isinstance(order[field], str):
            raise io.Reject(ERR_INV_FORMAT)

    for field in INT_FIELDS:
        if type(order[field]) is not int:
            raise io.Reject(ERR_INV_FORMAT)

    # and for quantity and price of order make sure they're not negative
    if order[QUANTITY] <= 0 or order[PRICE] <= 0:
        raise io.Reject(ERR_INVALID_ORDER_DATA)

def verify_message_approval_fields(approval: dict):
    """Verify the approval, that it contains all and only the fields needed for approval field and their types"""
    # verify the approval fields exist and only them
    if set(approval.keys()) != APPROVAL_FIELDS:
        raise io.Reject(ERR_INV_FORMAT)

    if not isinstance(approval[DECISION], str):
        raise io.Reject(ERR_INV_FORMAT)

    if not isinstance(approval[SUPERVISOR_ID], str):
        raise io.Reject(ERR_INV_FORMAT)

    if not isinstance(approval[APPROVED_AT], str):
        raise io.Reject(ERR_INV_FORMAT)

def verify_message_employee_signature(employee_signature, order: dict):
    """Verify the employee signature on order"""
    # Verify the public key can be loaded
    employee_public_key = security.load_public_key(ROLE_EMPLOYEE, order[EMP_ID])
    if employee_public_key is None: raise io.Reject(ERR_UNKNOWN_EMP)

    #Now verify the signature itself
    if not security.verify(employee_public_key, employee_signature, order):
        raise io.Reject(ERR_INV_EMP_SIGNATURE)

def verify_supervisor_signature(supervisor_signature, approval: dict, order: dict, employee_signature: str):
    """Verify the supervisor's signature on order"""
    #fetch the supervisor's public key using his id and verify it
    supervisor_public_key = security.load_public_key(ROLE_SUPERVISOR, approval[SUPERVISOR_ID])
    if supervisor_public_key is None: raise io.Reject(ERR_UNKNOWN_SUPERVISOR)

    #verify the signing
    supervisor_signed_data = {ORDER: order, EMP_SIGNATURE: employee_signature, APPROVAL: approval}

    if not security.verify(supervisor_public_key, supervisor_signature, supervisor_signed_data):
        raise io.Reject(ERR_INV_SUPERVISOR_SIGNATURE)

def verify_supervisor_authorized(order: dict, approval: dict):
    """Verify the supervisor of message is actually authorized to approve the order"""
    try:
        #access control holds for each supervisor who'se order he's allowed to authorize
        access_control = io.read_json(io.ACCESS_CONTROL_FILE)
    except (OSError, ValueError):
        raise io.Reject(ERR_ACCESS_DENIED)

    #verify that access control list is of type dictionary, fetch supervisors and make sure each item is actually
    # a supervisor info identified by the supervisor id
    if not isinstance(access_control, dict): raise io.Reject(ERR_ACCESS_DENIED)
    supervisors = access_control.get(SUPERVISORS)

    if not isinstance(supervisors, dict):
        raise io.Reject(ERR_ACCESS_DENIED)

    #fetch the info of the supervisor we're searching, verify the info is of valid types first, and then validate
    #he's authorized to approve it
    supervisor_info = supervisors.get(approval[SUPERVISOR_ID])
    if not isinstance(supervisor_info, dict): raise io.Reject(ERR_ACCESS_DENIED)
    authorized_employees = supervisor_info.get(EMPLOYEES)

    if not isinstance(authorized_employees, list): raise io.Reject(ERR_ACCESS_DENIED)

    max_total = supervisor_info.get(MAX_TOTAL)
    if type(max_total) is not int: raise io.Reject(ERR_ACCESS_DENIED)

    #Make sure he's not the employee he's otherizing to so he won't approve to himself
    employee_id = order[EMP_ID]
    if supervisor_info.get(EMP_ID) == employee_id: raise io.Reject(ERR_ACCESS_DENIED)

    # Now make sure the employee is actually in the employees list of this supervisor
    if employee_id not in authorized_employees: raise io.Reject(ERR_ACCESS_DENIED)

    # Now make sure the amount of the order is actually within the limit he's authorized to approve
    if order[QUANTITY] * order[PRICE] > max_total:
        raise io.Reject(ERR_ACCESS_DENIED)

def verify_approval_state(approval: dict):
    """Make sure the approval state is actually approved"""
    if approval[DECISION] != APPROVED:
        raise io.Reject(ERR_NOT_APPROVED)

def verify_order_not_existing(order: dict):
    """ Method makes sure an order with this id doesn't exist already"""
    try:
        accepted_data = io.read_json(io.ACCEPTED_ORDERS_FILE)
    except FileNotFoundError:
        accepted_data = {ACCEPTED_ORDERS_FILENAME: []}
    except (OSError, ValueError):
        raise io.Reject(ERR_INV_FORMAT)

    #should be dictionary
    if not isinstance(accepted_data, dict): raise io.Reject(ERR_INV_FORMAT)

    #fetch already existing orders from the orders file
    accepted_orders = accepted_data.get(ACCEPTED_ORDERS_FILENAME)

    #make sure there wasn't any error in generating the accepted orders
    if not isinstance(accepted_orders, list) or not all(isinstance(item, str) for item in accepted_orders):
        raise io.Reject(ERR_INV_FORMAT)

    #if order already in orders throw
    if order[ORDER_ID] in accepted_orders:
        raise io.Reject(ERR_REPLAY_DETECTED)

    # Save order id in all accepted orders and write it to the accepted orders json
    accepted_orders.append(order[ORDER_ID])

    io.write_json(
        io.ACCEPTED_ORDERS_FILE,
        {ACCEPTED_ORDERS_FILENAME: accepted_orders}
    )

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
    decoded_msg = verify_message_decodable(envelope)

    #verify the decoded value is a dictionary that contains all our required fields for an order
    if not isinstance(decoded_msg, dict) or set(decoded_msg.keys()) != REQUIRED_MSG_FIELDS:
        raise io.Reject(ERR_INV_FORMAT)

    #fetch all fields in message
    order = decoded_msg[ORDER]
    approval = decoded_msg[APPROVAL]
    employee_signature = decoded_msg[EMP_SIGNATURE]
    supervisor_signature = decoded_msg[SUPERVISOR_SIGNATURE]

    #verify types only
    if not isinstance(order, dict): raise io.Reject(ERR_INV_FORMAT)
    if not isinstance(employee_signature, str): raise io.Reject(ERR_INV_FORMAT)
    if not isinstance(approval, dict): raise io.Reject(ERR_INV_FORMAT)
    if not isinstance(supervisor_signature, str): raise io.Reject(ERR_INV_FORMAT)

    verify_message_order_fields(order, found)
    verify_message_approval_fields(approval)
    verify_message_employee_signature(employee_signature, order)
    verify_supervisor_signature(supervisor_signature, approval, order, employee_signature)
    verify_supervisor_authorized(order, approval)
    verify_approval_state(approval)
    verify_order_not_existing(order)

def run_verify(args):
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    found = { ORDER_ID: "" }
    try:
        try:
            envelope = io.read_json(args.input_file)
        except OSError as exc:
            raise io.UsageError("cannot read the input file: %s" % exc)
        except ValueError:
            raise io.Reject(ERR_INV_FORMAT)
        verify_message(envelope, found)
    except io.Reject as exc:
        io.write_result(args.result_file, REJECTED, found[ORDER_ID], exc.reason)
        io.write_log("Purchasing", ACT_VERIFY, found[ORDER_ID], REJECTED, exc.reason)
        return 1
    io.write_result(args.result_file, ACCEPTED, found[ORDER_ID], "")
    io.write_log("Purchasing", ACT_VERIFY, found[ORDER_ID], ACCEPTED, "")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog = "purchasing.py")
    commands = parser.add_subparsers(dest = "command", required = True)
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
