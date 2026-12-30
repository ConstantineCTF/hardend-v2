# Build, run and troubleshoot Community

Build on Linux with Go 1.25+ using `go build -trimpath -o hardend ./cmd/hardend` from the repository root. Keep `configs/config.yaml` with the source. To run from elsewhere, pass its absolute path; shell variables below are paths, not credentials:

```sh
source_dir="$HOME/hardend-v2"
"$source_dir/hardend" --config "$source_dir/configs/config.yaml" --scans kernel --format table
umask 077
"$source_dir/hardend" --config "$source_dir/configs/config.yaml" --quiet --scans kernel,filesystem --format json --output "$HOME/audit.json"
```

The path example assumes you cloned to that location; change it to the actual checkout. No root access is needed to build. Start audits with normal permissions and understand incomplete evidence before escalating. Never use blanket privileged container/host mounts as a shortcut. Reports can contain private host information.

The legacy `install.sh` builds and offers an optional system installation. Review it before running; it writes under `/usr/local`. Its installed config is `/usr/local/share/hardend/configs/config.yaml`, while the CLI's default is relative. Pass the installed absolute config explicitly. The recommended source build avoids assuming an installer or package release that does not exist.

| Symptom | Check |
| --- | --- |
| Config not found | Pass an absolute `--config`; current directory matters to the legacy default |
| Empty quiet stdout | `--quiet` suppresses stdout reports; use `--output` |
| Unsupported module | Only kernel/services/ssh/filesystem are registered; advertised future names are not checks |
| Service error in a container | Confirm systemd is usable; do not interpret missing infrastructure as a secure host |
| Unexpected SSH result | Legacy file parsing does not establish effective Include/Match configuration |
| Exit 1 | Critical-issue summary can trigger exit 1; inspect findings and stderr. Exit 0 is not a guarantee |
| HTML/JSON report | Both are free; select `--format html` or `--format json` and a private output path |

Never run suggested remediation automatically. A setting such as forwarding, mount execution or SSH authentication can be required by a router, Kubernetes workload or remote-access policy.
