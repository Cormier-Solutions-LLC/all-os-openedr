# Dolphin integration for Debian 13

This candidate routes managed local selections in Dolphin through the desktop selector used by OpenEDR. It covers ordinary activation, middle-click, and multi-selection. An enrolled account receives an error if the selector fails or any item in a selection is denied. The selector determines which unmanaged files Dolphin opens normally.

Build on Debian 13 amd64 using the Debian source repositories and the exact Dolphin source version reported by the script. Install that source package's build dependencies, then run the build as an unprivileged user.

~~~sh
version=$(sh packaging/debian/dolphin-intake/build-local.sh --source-version)
sudo apt-get build-dep "dolphin=$version"
mkdir -p ./dolphin-build
sh packaging/debian/dolphin-intake/build-local.sh ./dolphin-build
~~~

The build produces Debian packages and their corresponding source in a new directory. The Dolphin package depends on OpenEDR and the desktop selector. Keep the matching Dolphin data and library packages together for testing.

To prepare a versioned archive, pass the exact output directory reported by the build to the bundler.

~~~sh
sh packaging/debian/dolphin-intake/bundle.sh "$release_version" "$package_build_directory" ./dolphin-build
~~~

The archive contains the matching installation packages, corresponding Debian source, and a SHA-256 manifest. It carries the All OS OpenEDR project notice and license alongside Dolphin's copyright and the downstream patch's GPL notice and license.

Test this candidate in a disposable Debian desktop. Use the Debian archive version of Dolphin and its matching packages to roll back the experiment. KDE session and offline protection qualification are tracked in [issue #631](https://github.com/Cormier-Solutions-LLC/all-os-openedr/issues/631).
