# Vendored crate patches

* `xattr` 0.2.3 (pulled in by GPUI through `zed-async-tar`): libc 0.2.190+
  dropped `ENOATTR` on Linux/Android, so the published crate no longer builds
  there. The only change is `src/sys/mod.rs`, which maps `ENOATTR` to
  `ENODATA` on those targets. Remove this when GPUI moves to `xattr` 1.x.
