# Managed Thunar activation on Debian 13

This build routes local selections from Thunar through the OpenEDR launch
selectors for enrolled Xfce accounts. Supported executable files open in an
Xfce terminal connected to the local containment broker. The broker checks
the selected file identity again before allowing the application to start.
Other files keep their regular handlers when the selector allows the native
path.

Use an isolated Debian 13 amd64 lab with an enrolled workspace and the
matching OpenEDR core package. The test package is built against Debian
Thunar 4.20.2-1+deb13u1. To build the Debian packages and corresponding source
in a container, run the following command from the repository root.

~~~sh
docker build --output type=local,dest=./thunar-build packaging/debian/thunar-intake
~~~

The output includes matching binaries, the patched Debian source, and its
package changes file. To build without Docker, enable Debian source
repositories, install the exact Thunar build dependencies, create an
output directory, and run `sh packaging/debian/thunar-intake/build-local.sh
./thunar-build` as an unprivileged user.

Verify normal activation on a regular executable mount, then repeat with a
mixed selection, a managed shortcut, a denied digest, and the broker
stopped. Check that a harmless application and its child can write private
scratch files while Wazuh is offline. Compare protected local, SMB, and NFS
files before and after the attempted writes. Keep ordinary navigation and
document opens in the same test session as controls.

The terminal route targets applications that can run without a host
display. Restore the matching Debian Thunar packages together to remove the
experimental file manager integration. Keep the endpoint kernel policy in
place during the package change.
