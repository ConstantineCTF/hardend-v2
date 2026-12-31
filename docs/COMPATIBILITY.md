# Scope and compatibility

This is a Linux auditor with local `/proc`, filesystem, systemctl and configuration assumptions. Windows and macOS are not audited targets. Native Go compilation for an architecture does not establish checker accuracy on it. No broad Ubuntu/CentOS/ARM support or resource-use ceiling is claimed without a dated fixture result.

The product review uses an isolated Debian 12 amd64 VM, explicitly names the tested modules and sanitizes exported evidence. It is not permission to scan a developer workstation or a customer's host. Pro's separate booted/emulated test evidence is not proof of identical Community behavior. See EXAMPLES.md for the actual observed demonstration scope.

Only kernel, filesystem, SSH and services are initialized. Rule values are largely compiled in. Configured future modules and generic security references do not mean those checks or benchmark mappings exist. The legacy runner can skip missing modules and conflate module failure with findings. Review raw status/evidence rather than relying on a headline summary.

Community SSH reads the file rather than complete effective daemon state. Service detection and mount policy are sensitive to system role and environment. Reports are evidence for administrator review, not a claim of exploitability, compliance or automatic safe remediation.
