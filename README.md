# CertDeploy

An unpolished macOS 15 application for configuring certificates needed by Apple devices for use with EAP-TLS on WAP2 or WPA3 "Enterprise" networks at home.

- Generate a certificate and a signed configuration profile for each device using a pfSense CA and FreeRADIUS server.
- Create separate network presets so adding a new device only requires a name.
- Warns when certificates are about to expire or when profiles are out-of-date, renewing or rebuilding them in one click.
- View the contents of any .mobileconfig file see what's inside and check its signature.
- Private keys are stored in your login keychain. Everything in CertDeploy can be backed up in one passphrase-protected file package.
- Also supports devices that authenticate with EAP-PEAP and certificates exported from pfSense.
- Includes documentation and guides for setting up pfSense, the FreeRADIUS package, profile installation, and some basic troubleshooting.

I wanted to roll out EAP-TLS support with pfSense on my home network, but wanted a simpler way to manage all of it and keep everything straight. This might not be the best way or the right way of doing this, but it's certainly simple and it works.

![The main window of CertDeploy showing the setup checklist.](README_hero_image.png)

## Installation

CertDeploy is not signed with an Apple Developer ID and is not notarized. To launch it, you can either disable Gatekeeper, remove the quarantine flag manually with the command below (using the appropriate path for your installation, of course), navigate to System Settings > Privacy & Security and click "Open Anyway" after first attempting a launch, or build it yourself with Xcode (open `CertDeploy.xcodeproj` in Xcode and choose Product > Build).

```sh
xattr -dr com.apple.quarantine "/Applications/CertDeploy.app"
```

## System Requirements and Security

- macOS 15.6.0 or later, Apple Silicon only.
- Uses Apple's Hardened Runtime and is compliant with Swift 6 (Strict Concurrency and Strict Memory Safety); built against Xcode 26.3.

## Support

If you find a bug, please report it here on GitHub and I will try to fix it. If it affects macOS 15, I will try harder. Please be as thorough in your reporting as you can.

You're welcome to request features or changes if you're so-inclined, and I will give such requests due consideration, but just know that this application was built first and foremost for an audience of one and I consider it largely feature-complete at this time.

CertDeploy is available in English only, by design.

## Note

I am not a software engineer; all of the code for this project was written by Anthropic's Claude models. That said, I use all of the applications under this account regularly in my daily life, so while they're not perfect, I'm confident in their efficacy and general reliability.

## License

CertDeploy is free software, licensed under the GNU General Public License, version 3 only (GPL-3.0-only). Copyright © 2026 avenged110. The full license text is in `COPYING`.
