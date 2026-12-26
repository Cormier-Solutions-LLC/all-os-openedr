This software is subject to the terms of the Comodo Available Source License Agreement.

All OS OpenEDR is an independently maintained derivative of
[ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr).
See [LICENSE.md](LICENSE.md) for the license terms, copyright and Schedule A.
Upstream and vendored copyright, license and other proprietary notices apply to
their respective files. Schedule A excludes the Netfilter SDK and MadCodeHook
from the grant. Upstream binary releases and excluded SDK binaries are outside
the downstream release build.

The independent Linux protocol BPF source has separate terms in
packaging/debian/protocol-bpf-license.txt. The Debian package includes
those terms under /usr/share/doc/all-os-openedr/.

For production interoperability, review the limits on use with third-party
products in section 1.1(b) and the MSSP/SOC service provision in section 1.4.

The separate [Nautilus source patch](packaging/debian/nautilus-intake/openedr-intake.patch)
uses [LGPL-2.0-or-later](packaging/debian/nautilus-intake/COPYING.LIB) for the patch
itself. The build recipe preserves Debian's Nautilus copyright notices, the
package's GPL-3-or-later terms, and the upstream file-level notices. It produces
corresponding source alongside the locally built Nautilus packages.

The separate [Debian Bash patch](packaging/debian/bash-containment/openedr-execute.patch)
uses [GPL-3.0-or-later](packaging/debian/bash-containment/COPYING). Bash retains
its Free Software Foundation copyright and the upstream and Debian notices.
The optional Bash bundle includes the corresponding Debian source, patch,
build scripts, and the Bash licenses alongside the executable package.
