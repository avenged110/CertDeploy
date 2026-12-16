# CertDeploy

An unpolished macOS 15 application for <description>

<list>

<reason>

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
