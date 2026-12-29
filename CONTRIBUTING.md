# Contributing to iptv-bridge

Thank you for your interest in contributing to **iptv-bridge**! Contributions of all kinds are welcome—whether adding a regional ISP preset, implementing a new Option 60 encoder, improving cross-platform support, enhancing the decoupled Web UI, or fixing bugs.

## Quick Ways to Contribute

### 1. Submit a Regional ISP Compatibility Report or Preset (5 minutes)
If `iptv-bridge` works in your city/province:
- Open an **[ISP Compatibility Report](.github/ISSUE_TEMPLATE/isp_compatibility.yml)** issue, or
- Add a sanitized template under `presets/` and add a row to the compatibility matrix in `docs/guide/isp-matrix.md` with your GitHub handle (`Tested by @you`).
- **Never commit real PPPoE passwords, real STB MAC addresses, or real encrypted Option 60 tokens containing account info.** Always use placeholder values (`aa:bb:cc:dd:ee:01`, `your_account@iptv`, etc.).

### 2. Add a Dynamic Option 60 Encoder Plugin
Create a self-contained file under `internal/proto/ipoe/encoder_<name>.go` implementing `Option60Encoder` and register it in `init()`:

```go
package ipoe

func init() {
    RegisterEncoder("my-region-ctc", func() Option60Encoder {
        return &myRegionEncoder{}
    })
}
```

Include unit tests with synthetic test vectors in `internal/proto/ipoe/encoder_<name>_test.go`.

### 3. Build a Custom Web UI
`iptv-bridge` decouples its core from any UI through the versioned REST + SSE contract documented in `docs/openapi.yaml`. You can develop an independent frontend and mount it live via `ui.external_dir` in `config.yaml` without touching Go code.

## Development Workflow

```bash
# Run all tests with race detector
make test

# Run linter
make lint

# Build standard binary (with embedded Web UI)
make build

# Build headless binary (without embedded Web UI)
make build-headless
```

## Commit Style
We follow [Conventional Commits](https://www.conventionalcommits.org/):
- `feat:` new feature or protocol/preset addition
- `fix:` bug fix
- `perf:` performance improvement
- `refactor:` code refactoring without behavior change
- `docs:` documentation updates
- `test:` test additions or fixes
- `chore:` CI, release, or tooling changes
