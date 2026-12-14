#!/usr/bin/env python3

from getpass import getpass
from impacket.dcerpc.v5 import transport, samr


TARGET = "10.1.75.86"
PORT = 49664

DOMAIN = "MILLENNIUM.CORP"
USERNAME = "tester"


def enumerate_pages(dce, domain_handle, method, *args):
    """Enumerate paginated SAMR results."""

    results = []
    context = 0

    while True:
        try:
            response = method(
                dce,
                domain_handle,
                *args,
                enumerationContext=context
            )

        except samr.DCERPCSessionError as error:
            if "STATUS_MORE_ENTRIES" not in str(error):
                raise

            response = error.get_packet()

        try:
            entries = response["Buffer"]["Buffer"]
            results.extend(entries)
        except (KeyError, TypeError):
            pass

        status = int(response["ErrorCode"])
        next_context = int(response["EnumerationContext"])

        if status == 0:
            break

        if status != 0x105:
            raise RuntimeError(
                f"SAMR enumeration returned status {hex(status)}"
            )

        if next_context == context:
            raise RuntimeError("Enumeration context did not advance")

        context = next_context

    return results


def print_entries(title, entries, domain_sid):
    print(f"\n=== {title} ({len(entries)}) ===")

    base_sid = domain_sid.formatCanonical()

    for entry in entries:
        name = str(entry["Name"]).rstrip("\x00")
        rid = int(entry["RelativeId"])

        print(f"{name:35} RID={rid:<8} SID={base_sid}-{rid}")


def main():

    password = getpass("Password: ")

    binding = (
        f"ncacn_ip_tcp:{TARGET}[{PORT}]"
    )

    rpc_transport = transport.DCERPCTransportFactory(binding)
    dce = rpc_transport.get_dce_rpc()

    # RPC authentication
    dce.set_credentials(
        USERNAME,
        password,
        DOMAIN,
        "",
        ""
    )

    dce.set_auth_level(6)

    server_handle = None
    domain_handle = None

    try:

        print("[*] Connecting to SAMR over TCP...")

        dce.connect()
        dce.bind(samr.MSRPC_UUID_SAMR)

        print("[+] SAMR interface bound successfully")

        # Connect to SAM server
        server_handle = samr.hSamrConnect(dce)["ServerHandle"]

        # Enumerate domains
        response = samr.hSamrEnumerateDomainsInSamServer(
            dce,
            server_handle
        )

        domains = response["Buffer"]["Buffer"]

        domain_names = [
            str(item["Name"]).rstrip("\x00")
            for item in domains
        ]

        print("\n[*] Available SAM domains:")
        for name in domain_names:
            print("   ", name)

        # Select the non-Builtin domain
        candidates = [
            name for name in domain_names
            if name.lower() != "builtin"
        ]

        if len(candidates) != 1:
            raise RuntimeError(
                "Could not uniquely identify the domain. "
                "Select its NetBIOS name explicitly."
            )

        domain_name = candidates[0]

        # Resolve domain SID
        domain_sid = samr.hSamrLookupDomainInSamServer(
            dce,
            server_handle,
            domain_name
        )["DomainId"]

        print("\n[+] Domain:", domain_name)
        print("[+] Domain SID:", domain_sid.formatCanonical())

        # Open domain with account enumeration permission
        domain_handle = samr.hSamrOpenDomain(
            dce,
            server_handle,
            desiredAccess=samr.DOMAIN_LIST_ACCOUNTS,
            domainId=domain_sid
        )["DomainHandle"]

        # 1. Enumerate regular users
        users = enumerate_pages(
            dce,
            domain_handle,
            samr.hSamrEnumerateUsersInDomain,
            samr.USER_NORMAL_ACCOUNT
        )

        print_entries("DOMAIN USERS", users, domain_sid)

        # 2. Enumerate domain groups
        groups = enumerate_pages(
            dce,
            domain_handle,
            samr.hSamrEnumerateGroupsInDomain
        )

        print_entries("DOMAIN GROUPS", groups, domain_sid)

        # 3. Enumerate workstation and server accounts
        computer_filter = (
            samr.USER_WORKSTATION_TRUST_ACCOUNT |
            samr.USER_SERVER_TRUST_ACCOUNT
        )

        computers = enumerate_pages(
            dce,
            domain_handle,
            samr.hSamrEnumerateUsersInDomain,
            computer_filter
        )

        print_entries("COMPUTER ACCOUNTS", computers, domain_sid)

    finally:

        if domain_handle is not None:
            try:
                samr.hSamrCloseHandle(dce, domain_handle)
            except Exception:
                pass

        if server_handle is not None:
            try:
                samr.hSamrCloseHandle(dce, server_handle)
            except Exception:
                pass

        try:
            dce.disconnect()
        except Exception:
            pass


if __name__ == "__main__":
    main()
