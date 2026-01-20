# CYBERDUDEBIVASH SMB DC Zero-Day Auditor v1.1

© 2026 CYBERDUDEBIVASH Ecosystem – All Rights Reserved  
Authorized Production Tool for CVE-2026-20919 & Related SMB/DC Risks

**Purpose:** Audit Domain Controllers for SMB signing enforcement, SMBv1, IPv6 exposure, legacy Kerberos RC4, and related zero-day indicators.

## Features
- Local + Remote DC scanning (WinRM/PSSession)
- Scheduled Task creation (premium)
- Secure credential handling
- Branded HTML + CSV reports
- Verbose logging

## Prerequisites
- PowerShell 5.1+ (7+ recommended)
- Run as admin or with remote rights
- WinRM enabled for remote DCs (`Enable-PSRemoting`)

## Usage Examples
**Local DC:**
```powershell
.\cyberdudebivash_smb_dc_auditor.ps1 -Verbose
Remote Multi-DC (Premium Required):
PowerShell$cred = Get-Credential
.\cyberdudebivash_smb_dc_auditor.ps1 -DomainControllers "DC01.contoso.com","DC02.contoso.com" -Credential $cred -PremiumKey "your-32-char-key" -Verbose
Create Daily Scheduled Task (Premium):
PowerShell.\cyberdudebivash_smb_dc_auditor.ps1 -CreateScheduledTask -PremiumKey "your-key"

Licensing & Sales

Free: Local single-DC, basic checks
Enterprise: $99+ for remote, scheduling, support, customizations
Contact: iambivash@cyberdudebivash.com



Explore CYBERDUDEBIVASH ECOSYSTEM , Apps , Services , products , Professional Training , Blogs & more Cybersecurity Services .

https://cyberdudebivash.github.io/cyberdudebivash-top-10-tools/

https://cyberdudebivash.github.io/CYBERDUDEBIVASH-PRODUCTION-APPS-SUITE/

https://cyberdudebivash.github.io/CYBERDUDEBIVASH-ECOSYSTEM

https://cyberdudebivash.github.io/CYBERDUDEBIVASH


© 2026 CyberDudeBivash Pvt. Ltd. | Global Cybersecurity Authority  
Visit https://www.cyberdudebivash.com for tools, reports & services
Explore our blogs https://cyberbivash.blogspot.com  https://cyberdudebivash-news.blogspot.com 
& https://cryptobivash.code.blog to know more in Cybersecurity , AI & other Tech Stuffs.
 
 
 
