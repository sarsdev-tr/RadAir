## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings` passes (`0` warnings)
- [ ] `cargo check --locked -p radair --no-default-features --bin radair-sensor` passes
- [ ] `cargo test --locked --workspace` passes (including `golden_cli`)
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` passes
- [ ] `python3 scripts/license_audit.py` passes (no GPLv3-incompatible dependencies)
- [ ] No raw personal SSIDs, un-anonymized MACs, or host paths committed
