# HARDEND Community

Read-only Linux configuration auditing in Go. Inspect findings, review the observed values and keep reports on your own machine.

HARDEND Community checks selected **kernel settings, filesystem mounts/modules, SSH configuration and systemd services**. It already produces **table, JSON and HTML** reports. It does not apply fixes automatically, certify compliance or replace a security review.

## Start from source

Use Linux with Go 1.25 or later and Git. Review the configuration and source before assessing systems you own or are authorized to administer. Begin without root; some evidence needs additional authorized access.

```sh
git clone https://github.com/ConstantineCTF/hardend-v2.git
cd hardend-v2
go build -trimpath -o hardend ./cmd/hardend
./hardend --version
./hardend --help

umask 077
./hardend --config "$(pwd)/configs/config.yaml" --scans kernel --format table
./hardend --config "$(pwd)/configs/config.yaml" --scans kernel,filesystem --quiet --format json --output audit.json
./hardend --config "$(pwd)/configs/config.yaml" --scans kernel,filesystem --quiet --format html --output audit.html
```

Keep reports private: they can reveal system configuration. Open HTML locally. `--quiet` suppresses report stdout as well as some logging, so use `--output` when requesting a quiet file export. A non-zero scan exit may represent findings; inspect the report and errors rather than treating every non-zero result as a broken installation.

There is currently no maintained GitHub binary release returned by the repository API; the instructions above build the source. The legacy installer is optional and has a system configuration-path mismatch: pass the absolute `--config /usr/local/share/hardend/configs/config.yaml` after its system-wide installation. Do not assume a relative `configs/config.yaml` exists in another working directory. [Installation and troubleshooting](docs/GETTING_STARTED.md).

## What the results mean

Findings include a rule ID, status, severity, observed/expected values and manual remediation guidance. PASS describes that rule under the observed configuration; SKIP and INFO are not evidence that a system is secure. Severity summaries should count failed/warning findings, not successful or skipped checks. The free safety corrections fix that summary behavior and protect HTML/output files.

The evaluated score helper is an unweighted pass percentage of PASS/FAIL/WARN checks. An unassessed result is UNKNOWN. Neither a score nor the report's issue level measures exploitability or guarantees security. Community's legacy runner still has incomplete module/coverage semantics; review [scope and limitations](docs/COMPATIBILITY.md).

## Scope and limitations

- Four implemented modules: `kernel`, `services`, `ssh`, `filesystem`. Other names printed by legacy help or present in YAML are not implemented checker modules.
- Many rule values remain hard-coded. Module enablement and selected options are consumed, but YAML is not a complete dynamic policy engine.
- SSH reads a configuration file; it does not fully resolve effective `sshd` Include/Match behavior. Service results require a usable systemd environment; unavailable, inactive and absent states have legacy limitations.
- Containers observe their namespace. Merely mounting a host filesystem does not turn this tool into a host-root audit.
- `--stealth` is a legacy execution option, not a guarantee of invisibility, safety or completeness.
- No verified CIS/NIST benchmark mapping, formal compliance, enterprise support SLA, exhaustive CVE detection, measured memory ceiling or universal distro/architecture support is claimed.

These limitations are documented rather than converted into paid-only security fixes. [Security policy](SECURITY.md) and [contributing](CONTRIBUTING.md).

## Example output and design

![Actual sanitized Community JSON export](docs/images/community-json.jpg)

The examples include an authentic CLI capture and a sanitized offline sample from a disposable Linux demonstration. Captures identify their edition/build and fixture provenance; illustrative marketing graphics are not application screenshots. See [examples and provenance](docs/EXAMPLES.md).

```mermaid
flowchart LR
  CLI[CLI and explicit config] --> Runner[Selected enabled modules]
  Runner --> Linux[Local Linux observations]
  Linux --> Findings[Rule findings and limitations]
  Findings --> Reports[Table / JSON / HTML]
  Reports --> Review[Human review before changes]
```

## Community and Pro

Community remains free under MIT. HTML and JSON are **already Community features**. [HARDEND Pro](https://whop.com/hardend/hardend-pro/?utm_source=github&utm_medium=repository&utm_campaign=hardend-2.0.0&source=community-readme) offers its documented profiles, interactive reporting workflow, built-in completed-scan comparison and official signed delivery/activation. It is a one-time commercial product with its own stated compatibility limits. [Compare the editions](docs/EDITIONS.md) or inspect the [product website and sanitized examples](https://constantinectf.github.io/hardend-v2/); no Community feature is removed and inherited MIT rights are preserved.

## Support and license

Use [GitHub Issues](https://github.com/ConstantineCTF/hardend-v2/issues) for sanitized Community bugs and feature requests. For a vulnerability in HARDEND itself, follow [SECURITY.md](SECURITY.md). Commercial purchase/activation help belongs in the Whop purchase support channel; never post a key or raw license publicly.

Copyright and permissions remain in [LICENSE](LICENSE). Author/maintainer: ConstantineCTF. No telemetry or remote service is needed for Community's core local audit.
