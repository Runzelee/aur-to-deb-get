# Development Roadmap

## Milestones

| Release | Objective | Deliverables | Status |
|---|---|---|---|
| **v0.1** | Full-AUR survey & SQLite baseline | Zero-omission scan of 123,661 pkgbases, 3,756 URL probes, 2,758 offline APT simulations, 12-month commit frequency stats | Completed |
| **v0.2** | Core conversion engine & schema contracts | Modular package layout, SQLite adapter, declarative TOML codec, static `.SRCINFO`/`.deb` inspection & deduplication, policy engine, hardened `deb-get` exporter, CLI & unit tests | Completed |
| **v0.3** | Automated L1/L4/L5 isolated verification | Full-file strong digest verification, static maintainer-script/systemd audit, SHA-256 verified offline Ubuntu dependency bundler, dual-backend (`container` + `kvm`) install/upgrade/purge runner, TOML state persistence | Completed |
| **v0.4** | Pilot external repository | Verified golden-tier software published under `catalog/` and `repository/` (`manifest`, `packages/`, `index.json`) passing offline Ubuntu 24.04 L4/L5 checks | Completed |
| **v0.5** | Unattended GitHub Actions auto-approval | Daily scheduled workflow (`auto-sync.yml`), automatic Docker/Podman runtime detection, drift-guarded auto-upgrade (L5/L4), strict golden-tier auto-onboarding, quarantine reporting, and auto-commit | Current |
| **v1.0** | Public catalog & multi-arch expansion | Stable operations tracking human intervention per 1,000 packages/month; expand to Ubuntu 26.04 LTS, ARM64, and vendor APT repos | Future |

## Long-Term Success Metrics

1. **Net new Ubuntu packages**: Verified L4/L5 packages added beyond official Ubuntu repositories and `deb-get` `01-main`.
2. **Unattended update rate**: Share of upstream releases automatically verified and published without human action.
3. **Maintenance burden**: Manual interventions required per 1,000 maintained packages per month.
