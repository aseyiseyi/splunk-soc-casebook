# CASE-001: Website Defacement of imreallynotbatman.com

| Field | Value |
|---|---|
| Dataset | Splunk Boss of the SOC (BOTS) v1, attack only |
| Analyst | Paul Olayide |
| Incident date | 2016-08-10 |
| Target | Wayne Enterprises public website, imreallynotbatman.com (Joomla CMS on web server 192.168.250.70) |
| Severity | **Critical** (full server compromise) |
| Verdict | **True positive. Confirmed breach, backdoor installed, website defaced.** |

## Executive Summary
A single threat actor using two IP addresses scanned the company website for vulnerabilities, brute forced the Joomla administrator login, and logged in with the guessed password `batman`. Within 9 minutes of finding the password, the attacker uploaded a web shell and a backdoor program, gained command line access to the Windows web server through a reverse shell, and replaced the site's content with a defacement image. The intrusion detection system raised thousands of alerts during the attack, but none were acted on.

## Timeline (2016-08-10)
| Time | Source | Event | Evidence |
|---|---|---|---|
| 17:36:45 | 40.80.148.42 | Vulnerability scanning begins (Acunetix), 17,546 requests in total | stream:http, suricata |
| 17:45:09 | 23.22.63.114 | Brute force against the Joomla admin login begins (`Python-urllib/2.7`) | stream:http |
| 17:46:33 | 23.22.63.114 | Brute force finds the password `batman` | stream:http (form_data) |
| 17:48:05 | 40.80.148.42 | Attacker logs in as `admin` with `batman` from a browser (Internet Explorer 11) | stream:http |
| 17:52:47 | 40.80.148.42 | Uploads `3791.exe` and `agent.php` through the admin page | stream:http (part_filename) |
| 17:55:22 | 23.22.63.114 | Web shell `agent.php` first used (194 requests until 18:21:34) | stream:http |
| 17:56:18 | Web server | `php-cgi.exe` → `cmd.exe` → `3791.exe` executes | Sysmon EventID 1 |
| 17:56:19 | Web server | `3791.exe` connects out to 23.22.63.114 on port 3791 (reverse shell) | Sysmon EventID 3 |
| 17:58:23 | Web server | `3791.exe` spawns `cmd.exe` (attacker command access) | Sysmon EventID 1 |
| 18:06:21 | Web server | Server downloads the defacement image from the attacker (again at 18:13:46) | stream:http |
| 18:08:13 | Web server | `3791.exe` spawns `cmd.exe` again | Sysmon EventID 1 |
| 18:22:27 | 40.80.148.42 | Last observed attacker activity | stream:http |

## Investigation

### 1. Identifying the attackers
Grouping web traffic to the site by source and destination showed the web server (192.168.250.70) and two outliers: **40.80.148.42** (17,482 requests) and **23.22.63.114** (1,235 requests). A normal visitor makes a handful of requests.

### 2. Vulnerability scan (40.80.148.42)
* User-Agent values contained scanner test payloads, including `print(md5(acunetix_wvs_security_test))`, SQL injection tests and command injection tests.
* Suricata independently fired **"ET SCAN Acunetix Version 6 (Free Edition) Scan Detected"**, plus Cross Site Scripting, SQL injection, XXE (XML External Entity) and Shellshock (CVE-2014-6271) signatures.
* Top requested paths revealed the site runs **Joomla**, with heavy probing of the search component and path traversal attempts (`/windows/win.ini`, `/boot.ini`).

### 3. Brute force and credential compromise (23.22.63.114)
* 412 POST requests to `/joomla/administrator/index.php`, all with `username=admin` and passwords from a common wordlist, at about 10 attempts per second.
* Extracting the password with `rex` and counting by password showed that `batman` was the only password used twice: once by the brute force tool (23.22.63.114) and once by the attacker logging in (40.80.148.42).
* Passwords were readable in plain text, so the admin login used **unencrypted HTTP**.

### 4. Web shell and backdoor
* One upload from 40.80.148.42 contained `3791.exe` and `agent.php`. The `agent.php` path had already stood out as a non standard Joomla file with 194 requests.
* Sysmon process creation events (extracted from raw XML with `rex`) show the chain `php-cgi.exe` → `cmd.exe /c "3791.exe 2>&1"` → `3791.exe`. **A web server's PHP engine spawning `cmd.exe` is a classic web shell signature.**
* `3791.exe` connected out to **23.22.63.114:3791** one second after launch and then spawned command prompts: a **reverse shell**.

### 5. Malware analysis (hash lookup)
| Field | Value |
|---|---|
| File | 3791.exe (original name `ab.exe`), 72.07 KB |
| MD5 | AAE3F5A29935E6ABCC2C2754D12A9AF0 |
| SHA256 | ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d |
| VirusTotal | **66/71** vendors flag it as malicious |
| Notes | A trojanized copy of ApacheBench (`ab.exe`). YARA rules match the **Shikata Ga Nai** encoder, which is associated with Metasploit payloads. The Zenbox sandbox flags it as a trojan. |

### 6. Defacement
The web server itself made an outbound request to `prankglassinebracket[.]jumpingcrab[.]com:1337` (23.22.63.114) for `poisonivy-is-coming-for-you-batman.jpeg`. Web servers normally receive connections rather than start them, so an outbound download to an attacker IP on port 1337 confirms the server was under attacker control. `jumpingcrab.com` is a free dynamic DNS domain often used for throwaway infrastructure.

## Indicators of Compromise
| Type | Value | Role |
|---|---|---|
| IP | 40.80.148.42 | Scanning, admin login, file upload |
| IP | 23.22.63.114 | Brute force, web shell use, reverse shell listener, defacement image host |
| Domain | prankglassinebracket[.]jumpingcrab[.]com | Defacement image host |
| File | 3791.exe, MD5 AAE3F5A29935E6ABCC2C2754D12A9AF0 | Reverse shell backdoor |
| File | agent.php | Web shell |
| File | poisonivy-is-coming-for-you-batman.jpeg | Defacement image |
| Network | TCP 3791 and TCP 1337 outbound | Reverse shell and image download |
| User-Agent | Python-urllib/2.7 | Brute force tool |

## MITRE ATT&CK Mapping
| Tactic | Technique | Evidence |
|---|---|---|
| Reconnaissance | T1595.002 Active Scanning: Vulnerability Scanning | Acunetix scan |
| Credential Access | T1110.001 Brute Force: Password Guessing | 412 login attempts |
| Initial Access | T1078 Valid Accounts | Login as admin with the guessed password |
| Persistence | T1505.003 Server Software Component: Web Shell | agent.php |
| Command and Control | T1105 Ingress Tool Transfer | Upload of 3791.exe, download of the defacement image |
| Execution | T1059.003 Command and Scripting Interpreter: Windows Command Shell | cmd.exe spawned by php-cgi.exe and 3791.exe |
| Command and Control | T1571 Non-Standard Port | Ports 3791 and 1337 |
| Impact | T1491.002 Defacement: External Defacement | Website image replaced |

## Root Causes
1. **Weak, guessable admin password** themed on the site's own name.
2. **No account lockout or rate limiting:** hundreds of failed logins in minutes went unblocked.
3. **Admin panel exposed to the internet** with no MFA (Multi Factor Authentication) or IP restriction.
4. **Admin login over HTTP**, sending credentials unencrypted.
5. **IDS alerts not acted on:** Suricata detected the scan and the attack payloads in real time.
6. **No egress filtering:** the web server could open outbound connections to arbitrary internet hosts and ports.

## Recommendations
**Immediate:** isolate the web server, block both IPs and the domain, remove `agent.php` and `3791.exe`, reset all Joomla and server credentials, and rebuild the server from a known good image (a backdoored server cannot be trusted after cleanup).

**Hardening:** enforce strong passwords and MFA on the admin panel, restrict `/administrator` to internal IPs or a VPN (Virtual Private Network), add account lockout, enable HTTPS only, and block outbound traffic from the web server except to required update services.

**Detection:** alert on (1) more than 20 failed logins to an admin page from one source within 5 minutes, (2) a web server process (`php-cgi.exe`, `w3wp.exe`) spawning `cmd.exe` or `powershell.exe`, (3) outbound connections from web servers to non standard ports, and (4) Suricata scanner signatures against public facing servers.

## Lessons Learned
* Two IPs can be one actor. The hand offs between them, minutes apart, tied them together.
* Counting how many times each password was used revealed the successful one without any login success logs.
* When automatic field extraction fails on large or XML events, `rex` against the raw event recovers the data.
* Network evidence showed the upload; endpoint evidence (Sysmon) proved execution. Confirm with a second source.
