# ios-krw2

## KRW backends (rewired)

`ds_run()` in `src/yh/yh_kernel.m` now tries the **DopaminePlus AVE** kernel
exploit first, then falls back to the legacy darksword/opa334 chain:

1. **DopaminePlus AVE** — `src/ave/ave_exploit.{h,m}` copied unchanged from
   `mkz-lena/DopaminePlus @ 8439a5f` (`Xen0n/ave_exploit.{h,m}`), wrapped by
   `src/ave/dp_ave_bridge.m`. AppleAVE2 DPBRequirements overflow:
   `CVE-2026-112466` (kread) / `CVE-2026-112470` (kwrite).
   Selected when `ave_kread_is_ready()` reports a kread primitive.
2. **darksword / opa334** — `src/kexploit/kexploit_opa334.m` (unchanged).

`src/kexploit/krw.m` dispatches the public `kread*/kwrite*/kreadbuf/kwritebuf`
API to the active backend: when `dp_ave_active()` is non-zero every access
goes through `dp_ave_kread64` / `dp_ave_kwrite64`; otherwise through
`early_kread64` / `early_kwrite64`. Sub-word writes stay read-modify-write.

The DopaminePlus repository itself is not modified.
