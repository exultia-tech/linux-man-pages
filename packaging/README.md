# Distro Packaging (`xul-man-pages` / `xul-man-pages-extra`)

Zero-conflict **`BSD-3-Clause`** manual page supplement for Linux 6.13–7.4 and glibc 2.42–2.44 (https://obol.exultia.tech/man).
Install `xul-man-pages` for the full `/usr/local/share/man` overlay, or `xul-man-pages-extra` for **only** newly authored pages absent from upstream `man-pages`, Debian `manpages-dev`, and Fedora `man-pages` under `/usr/share/man`.

## Debian / Ubuntu (Signed APT Repository)

```sh
curl -fsSL https://man.exultia.tech/apt/xul-man-pages.gpg | sudo tee /usr/share/keyrings/xul-man-pages.gpg >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/xul-man-pages.gpg] https://man.exultia.tech/apt stable main' | sudo tee /etc/apt/sources.list.d/xul-man-pages.list
sudo apt update && sudo apt install xul-man-pages
# Or zero-conflict BSD-3-Clause /usr/share/man supplement only:
sudo apt install xul-man-pages-extra
```

## Arch Linux (AUR)

Copy `aur/PKGBUILD` (and `aur/.SRCINFO`) to build with `makepkg -si`.

## Fedora / RHEL (COPR / RPM)

Build `noarch` RPM using `rpm/xul-man-pages-extra.spec`.

## Alpine Linux

Build using `alpine/APKBUILD` (`abuild -r`).

## Included Pages (`xul-man-pages-extra`)

- `man/man2/fchroot.2`
- `man/man2/getxattrat.2`
- `man/man2/listns.2`
- `man/man2/listxattrat.2`
- `man/man2/mseal.2`
- `man/man2/removexattrat.2`
- `man/man2/rseq.2`
- `man/man2/rseq_slice_yield.2`
- `man/man2/setxattrat.2`
- `man/man2/uprobe.2`
- `man/man2const/FS_IOC_GETLBMD_CAP.2const`
- `man/man2const/FS_IOC_SHUTDOWN.2const`
- `man/man2const/NS_GET_ID.2const`
- `man/man2const/PR_CFI_BRANCH_LANDING_PADS.2const`
- `man/man2const/PR_CFI_ENABLE.2const`
- `man/man2const/PR_GET_CFI.2const`
- `man/man2const/PR_GET_SHADOW_STACK_STATUS.2const`
- `man/man2const/PR_LOCK_SHADOW_STACK_STATUS.2const`
- `man/man2const/PR_MTE_STORE_ONLY.2const`
- `man/man2const/PR_RSEQ_SLICE_EXTENSION.2const`
- `man/man2const/PR_RSEQ_SLICE_EXTENSION_GET.2const`
- `man/man2const/PR_RSEQ_SLICE_EXTENSION_SET.2const`
- `man/man2const/PR_RSEQ_SLICE_EXT_ENABLE.2const`
- `man/man2const/PR_SET_CFI.2const`
- `man/man2const/PR_SHADOW_STACK_PUSH.2const`
- `man/man2const/PR_SHADOW_STACK_WRITE.2const`
- `man/man2const/PR_SYS_DISPATCH_EXCLUSIVE_ON.2const`
- `man/man2const/PR_SYS_DISPATCH_INCLUSIVE_ON.2const`
- `man/man2const/PR_TIMER_CREATE_RESTORE_IDS_GET.2const`
- `man/man2const/PR_TIMER_CREATE_RESTORE_IDS_OFF.2const`
- `man/man2const/PR_TIMER_CREATE_RESTORE_IDS_ON.2const`
- `man/man3/cfsetbaud.3`
- `man/man3/free_aligned_sized.3`
- `man/man3/free_sized.3`
- `man/man3/memalignment.3`
- `man/man3/mseal.3`
