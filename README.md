# All OS OpenEDR

This repository preserves the source and history of [ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr) and adds a Linux endpoint detection and Wazuh integration preview. This software is subject to the terms of the Comodo Available Source License Agreement. Use and redistribution are governed by [LICENSE.md](LICENSE.md) and the [notices](NOTICE.md).

| Component | Current scope |
| --- | --- |
| Debian 13 | Versioned package for kernel process tracking, file provenance, removable-storage monitoring and opt-in transfer tracing, configuration monitoring, executable evidence, [offline application containment](docs/all-os-openedr.md#enroll-a-debian-13-endpoint-for-offline-containment), IMA and AppArmor enforcement, Samba writer authorization, opt-in TCP, DNS, HTTP and FTP observations, and network isolation |
| Ubuntu LTS | Core process collector with [systemd qualification on Ubuntu 24.04 and 26.04 amd64](docs/all-os-openedr.md#ubuntu-lts-core-collector) |
| Enterprise Linux and Fedora | RPM source builds with container qualification on Rocky Linux 9 and 10 and Fedora 44 |
| Arch Linux | Versioned pacman package and opt-in systemd service for x86_64 |
| Alpine Linux | APK source build and opt-in OpenRC service qualified in Alpine 3.23 and 3.24 containers |
| Wazuh | Direct collection of preview JSON and Linux Audit events, plus signed operator-triggered network isolation |
| OpenSearch | Wazuh alert forwarding example for an existing TLS-protected cluster |
| Kubernetes | Helm chart and read-only management API for this telemetry |
| macOS | Installer entry point stub |
| Windows | Upstream Windows source. See the [build inputs and redistribution requirements](docs/all-os-openedr.md#production-interoperability-and-windows-distribution). |

See the [installation and delivery guide](docs/all-os-openedr.md), [release notes](CHANGELOG.md), [downloads](https://github.com/Cormier-Solutions-LLC/all-os-openedr/releases), [project board](https://github.com/orgs/Cormier-Solutions-LLC/projects/5), and [milestones](https://github.com/Cormier-Solutions-LLC/all-os-openedr/milestones).

Debian 13 amd64 users can install the [optional Bash bundle](docs/all-os-openedr.md#contain-direct-bash-launches) to route direct launches from enrolled Downloads, protected intake, and selected workspaces through offline containment. The enrolled shell also contains managed script files, command strings, and noninteractive standard input passed to Debian's Bash, Dash, and `sh`. Enrolled accounts with the Python grant can route Python commands, standard input, terminal sessions, and workspace modules through the local broker. The [Node.js grant](docs/all-os-openedr.md#contain-standalone-nodejs-scripts) covers standalone CommonJS and ES modules and bounded project snapshots. The [Perl grant](docs/all-os-openedr.md#run-executable-perl-scripts-in-containment) covers executable scripts, file operands, inline commands, and noninteractive program input.

The [Ruby](docs/all-os-openedr.md#contain-executable-ruby-scripts) and [Zsh](docs/all-os-openedr.md#contain-executable-zsh-scripts) grants cover supported managed scripts and interactive sessions. The [Fish grant](docs/all-os-openedr.md#contain-managed-fish-scripts-and-terminal-sessions) covers managed script files, inline commands, piped source, and private interactive sessions. The [Java 21 grant](docs/all-os-openedr.md#contain-java-21-archives) covers managed JARs. For executable [Type 2 AppImages](docs/all-os-openedr.md#run-a-managed-type-2-appimage), the broker checks the sealed image before extracting it inside containment. Administrators can configure the archive and scratch limits for larger images.

For a Debian 13 amd64 KDE Wayland session, the [optional Dolphin bundle](docs/all-os-openedr.md#use-dolphin-for-managed-application-launches) routes managed application launches through offline containment. For Xfce, the [optional Thunar bundle](docs/all-os-openedr.md#use-thunar-for-managed-application-launches) routes managed terminal applications through the local broker.

Administrators can assign OpenEDR Bash as the default login shell for an active local Debian enrollment and restore the original shell during withdrawal.

Debian administrators can persist [AppArmor enforcement for enrolled workspaces](docs/all-os-openedr.md#deny-stock-interpreter-reads-in-enrolled-workspaces) and refresh it in place as enrollment changes.

The [Debian package lifecycle guide](docs/all-os-openedr.md#upgrade-or-remove-the-debian-packages) covers upgrades and safe removal of an enrolled endpoint. The removal check preserves managed intake files, catalogs, and logs.

On Debian 13 amd64, administrators can block writes to protected directories and restrict executables for selected accounts' scheduled jobs. The kernel enforces these controls while Wazuh is offline. [Systemd user services and timers](docs/all-os-openedr.md#protect-systemd-user-services-and-timers) · [Cron jobs](docs/all-os-openedr.md#protect-cron-jobs) · [At and batch jobs](docs/all-os-openedr.md#protect-at-and-batch-jobs)

Debian 13 is the priority for Windows OpenEDR feature parity. Release qualification requires endpoint protection and response, alongside monitoring, investigation, and fleet management. The project tracks the Windows agent version and edition for each outcome. Xcitium's FAQ lists full endpoint protection, ZeroDwell containment, and RMM among its paid capabilities. [Debian parity milestone](https://github.com/Cormier-Solutions-LLC/all-os-openedr/milestone/14) · [Xcitium Free EDR](https://www.xcitium.com/free-edr/)

## Upstream OpenEDR documentation
[![OpenEDR](https://techtalk.comodo.com/wp-content/uploads/2020/09/logo_small.jpg)](https://openedr.com/)
[![Slack](https://img.shields.io/badge/slack-join-blue.svg)](https://openedr.com/register/) [![Email](https://img.shields.io/badge/email-join-blue.svg)](mailto:register@openedr.com)

[![OpenEDR - Getting Started](https://techtalk.comodo.com/wp-content/uploads/2022/10/Screenshot_3.jpg)](https://www.youtube.com/watch?v=lfo_fyinvYs "OpenEDR - Getting Started")    

We at OpenEDR believe in creating a cybersecurity platform with its source code openly available to the public,  where products and services can be provisioned and managed together. EDR is our starting point.
OpenEDR is a full-blown EDR capability. It is one of the most sophisticated, effective EDR code base in the world and with the community’s help, it will become even better.

OpenEDR is free and its source code is open to the public. OpenEDR allows you to analyze what’s happening across your entire environment at the base-security-event level. This granularity enables accurate root-causes analysis needed for faster and more effective remediation. Proven to be the best way to convey this type of information, process hierarchy tracking provides more than just data, they offer actionable knowledge. It collects all the details on endpoints, hashes, and base and advanced events. You get detailed file and device trajectory information and can navigate single events to uncover a larger issue that may be compromising your system.

OpenEDR’s security architecture simplifies *breach detection, protection, and visibility* by working for all threat vectors without requiring any other agent or solution. The agent records all telemetry information locally and then will send the data to locally hosted or cloud-hosted ElasticSearch deployments. Real-time visibility and continuous analysis are vital elements of the entire endpoint security concept. OpenEDR enables you to perform analysis into what's happening across your environment at base event level granularity. This allows accurate root cause analysis leading to better remediation of your compromises. Integrated Security Architecture of OpenEDR delivers Full Attack Vector Visibility including MITRE Framework. 

## Quick Start
The community response to OpenEDR has been absolutely amazing! Thank you. We had a lot of requests from people who want to deploy and use OpenEDR easily and quickly. We have a roadmap to achieve all these. However in the meanwhile, we have decided to use the Comodo Dragon Enterprise platform with OpenEDR to achieve that. By simply opening an account, you will be able to use OpenEDR. No custom installation, no log forwarding configuration, or worrying about storing telemetry data. All of that is handled by the Comodo Dragon Platform. This is only a short-term solution until all the easy-to-use packages for OpenEDR is finalized. In the meanwhile do take advantage of this by emailing quick-start@openedr.com to get you up and running!


## Components
The Open EDR consists of the following components:

* Runtime components
  * Core Library – the basic framework; 
  * Service – service application;
  * Process Monitor – components for per-process monitoring; 
    * Injected DLL – the library which is injected into different processes and hooks API calls;
    * Loader for Injected DLL – the driver component which loads injected DLL into each new process
    * Controller for Injected DLL – service component for interaction with Injected DLL;
  * System Monitor – the genetic container for different kernel-mode components;
  * File-system mini-filter – the kernel component that hooks I/O requests file system;
  * Low-level process monitoring component – monitors processes creation/deletion using system callbacks
  * Low-level registry monitoring component – monitors registry access using system callbacks
  * Self-protection provider – prevents EDR components and configuration from unauthorized changes
  * Network monitor – network filter for monitoring the network activity;
* Installer

Generic high-level interaction diagram for runtime components

![](https://techtalk.comodo.com/wp-content/uploads/2020/09/image.png)

For details, you can refer here: https://techtalk.comodo.com/2020/09/19/open-edr-components/

# Community
* Community Forums: https://community.openedr.com/
* Join Slack [![Slack](https://img.shields.io/badge/slack-join-blue.svg)](https://openedr.com/register/)
* Registration [![Email](https://img.shields.io/badge/email-join-blue.svg)](mailto:register@openedr.com)

# Roadmap
Please refer here for project roadmap : https://github.com/ComodoSecurity/openedr_roadmap/projects/1

## Getting Started

Please take a look at the following documents.

1. [Getting Started](getting-started/InstallationInstructions.md)
2. [Build Instructions](getting-started/BuildInstructions.md)
3. [Docker Installation](getting-started/DockerInstallation.md)
4. [Setting up Elasticsearch Kibana and Logstash](getting-started/SettingELK.md)
5. [Setting up Openedr and File beat](getting-started/SettingFileBeat.md)
6. [Editing Alerting Policies](getting-started/EditingAlertingPolicies.md)
7. [Setting Up Kibana](getting-started/SettingKibana.md)

 
 # Releases
https://github.com/ComodoSecurity/openedr/releases/tag/release-2.5.1
# Screenshots
How OpenEDR integration with a platform looks like and also a showcase for openedr capabilities

Detection / Alerting
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_1.jpg)](https://enterprise.comodo.com/dragon/)

Event Details
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_2.jpg)](https://enterprise.comodo.com/dragon/)

Dashboard
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_3.jpg)](https://enterprise.comodo.com/dragon/)

Process Timeline
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_4.jpg)](https://enterprise.comodo.com/dragon/)

Process Treeview
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_5.jpg)](https://enterprise.comodo.com/dragon/)


Event Search
[![OpenEDR](https://github.com/ComodoSecurity/openedr/blob/main/docs/screenshots/Screenshot_6.jpg)](https://enterprise.comodo.com/dragon/)
