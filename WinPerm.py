
import os
import argparse
import win32security
import win32con


def get_account_name(sid):
    """Resolve a Windows SID into an account name."""
    try:
        name, domain, _ = win32security.LookupAccountSid(None, sid)
        return f"{domain}\\{name}" if domain else name
    except win32security.error:
        return "Unknown Account"


def audit_permissions(path):
    """Read and display the target's Windows DACL."""
    if os.name != "nt":
        print("[!] This tool only supports Windows.")
        return

    if not os.path.exists(path):
        print(f"[!] Path does not exist: {path}")
        return

    try:
        security_descriptor = win32security.GetNamedSecurityInfo(
            path,
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
        )

        dacl = security_descriptor.GetSecurityDescriptorDacl()

        if dacl is None:
            print("[!] NULL DACL detected: access is unrestricted.")
            return

        print(f"\nPermission audit: {path}")
        print("-" * 65)

        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)

            ace_type, ace_flags = ace[0]
            access_mask = ace[1]
            sid = ace[2]

            if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE:
                permission_type = "ALLOW"
            elif ace_type == win32security.ACCESS_DENIED_ACE_TYPE:
                permission_type = "DENY"
            else:
                permission_type = f"OTHER ({ace_type})"

            inherited = bool(
                ace_flags & win32security.INHERITED_ACE
            )

            account = get_account_name(sid)

            print(f"Account    : {account}")
            print(f"Permission : {permission_type}")
            print(f"Access Mask: 0x{access_mask:08X}")
            print(f"Inherited  : {inherited}")
            print("-" * 65)

    except Exception as error:
        print(f"[!] Audit failed: {error}")


def main():
    parser = argparse.ArgumentParser(
        description="Read-only Windows ACL Permission Auditor"
    )

    parser.add_argument(
        "path",
        help="File or directory to audit"
    )

    args = parser.parse_args()
    audit_permissions(args.path)


if __name__ == "__main__":
    main()
