# Contributing

Preserve the MIT license and established free functionality, including HTML/JSON reporting. Describe the concrete configuration rule, applicability, evidence source and limitations. Avoid generic hardening advice that can break remote SSH, routers or container hosts.

Use Linux fixtures and disposable VMs rather than scanning a personal workstation. Run `go test -race ./...`, `go vet ./...` and `gofmt` with the declared Go toolchain. Add tests that prove a real defect or changed behavior; preserve skips/unknown coverage honestly. Do not add telemetry, exploitation, credentials or production host details.

Keep security fixes separate from marketing and commercial differentiation. Use SECURITY.md for private vulnerability reports. Documentation should describe actual runner modules and CLI flags, not planned features.
