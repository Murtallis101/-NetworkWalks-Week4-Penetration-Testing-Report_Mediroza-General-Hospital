Security Assessment & Penetration Testing Report
Mediroza General Hospital — External Web Application & Infrastructure Assessment
  

Engagement Metadata
Attribute
Details
Prepared By
Murtallis Marcus Roux
Program / Engagement
NetworkWalks Cybersecurity Internship — Week 4 (Black-Box Assessment)
Target Scope
medirozahospital.com (199.188.201.16)
Assessment Date
November 25, 2026
Overall Threat Level
CRITICAL


Table of Contents
Executive Summary
Assessment Summary Matrix
Technical Methodology & Detailed Findings
Prioritized Remediation Roadmap
Conclusion

1. Executive Summary
This Week 4 black-box penetration testing and vulnerability assessment evaluated the external web presence of Mediroza General Hospital (medirozahospital.com, IP 199.188.201.16). Testing progressed from passive and active network reconnaissance to a confirmed Critical exposure of internal organizational and financial records.
External Footprint: Network and DNS enumeration mapped 11 open TCP ports, mail routing infrastructure, hosting headers, and a LiteSpeed Web Application Firewall (WAF).
Application & File Exposure: Testing on the Patient Portal login interface revealed verbose PHP/MySQL error handling; inspection of the laboratory reports dashboard uncovered three password-protected pathology PDFs that succumbed to dictionary-based password recovery; and open directory indexing under /old/ exposed a publicly downloadable SQL database backup (mediroza_db_backup_2019.sql) containing staff HR/payroll and shareholder ownership schema.
Evidential Discipline & Rating Rationale
Overall Threat Level: CRITICAL. Unauthenticated public access to a full internal HR and shareholder database backup under /old/ requires no exploit chain beyond browsing an indexed directory and independently warrants a Critical rating. In accordance with disciplined reporting standards, demonstrated evidence is strictly separated from items requiring controlled validation—specifically, whether the verbose SQL syntax warning is exploitable beyond error disclosure, and the exact authentication path used to reach the Patient Reports dashboard.

2. Assessment Summary Matrix
ID
Assessment Area
Key Observations
Threat Level
01
Network & Service Recon
11 open TCP ports mapped via Nmap (21, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995); load balancer / shared hosting detected
LOW–INFO
02
HTTP & WAF Fingerprint
HTTP/2 200 response with LiteSpeed headers; LiteSpeed WAF detected via wafw00f
INFO
03
DNS Enumeration
Resolves to 199.188.201.16; SOA, NS, MX (jellyfish.systems), SPF, and DMARC (p=none) enumerated
LOW
04
Patient Portal Error Handling
Malformed input (admin'--) triggers verbose mysqli_query() SQL syntax error on login form
MEDIUM
05
Patient Reports Dashboard
3 password-protected pathology PDFs listed; authentication/authorization path requires retest
HIGH (Needs Validation)
06
PDF Password Strength
All 3 pathology PDFs (patient_report_1.pdf to 3.pdf) cracked via dictionary attack
HIGH
07
Public Database Backup
Directory indexing at /old/ exposes mediroza_db_backup_2019.sql (staff salaries & shareholders)
CRITICAL


3. Technical Methodology & Detailed Findings
3.1 Reconnaissance and Service Discovery — [LOW–INFORMATIONAL]
Objective: Enumerate open TCP ports and running service versions on medirozahospital.com to map the external attack surface.
Execution:
nmap -sV medirozahospital.com
Observations & Findings:
Target domain resolves to 199.188.201.16 (reverse DNS: server274-1.web-hosting.com).
Nmap identified 11 open TCP ports (with 989 filtered ports):
File & Mail Services: FTP (21/tcp, tcpwrapped), SMTP (25/tcp), POP3/IMAP (110, 143, 993, 995/tcp, Dovecot), SMTP submission/SSL (465, 587/tcp, Exim smtpd 4.100.1).
DNS & Web Proxies: DNS (53/tcp, BIND banner), HTTP/HTTPS reverse proxies (80/tcp and 443/tcp, HAProxy 2.0.0 or later).
Service version banners map the exposed footprint but do not independently confirm service exploitability.
Risk Assessment: Low–Informational. Establishes baseline external exposure without confirming an active vulnerability.

3.2 HTTP Response Headers and WAF Fingerprinting — [INFORMATIONAL]
Objective: Inspect web server response headers and determine whether a Web Application Firewall protects the application.
Execution:
curl -I https://medirozahospital.com
wafw00f medirozahospital.com
Observations & Findings:
curl returned HTTP/2 200 with server: LiteSpeed and x-turbo-charged-by: LiteSpeed headers.
wafw00f (v2.4.2) confirmed the application sits behind a LiteSpeed (LiteSpeed Technologies) WAF.
Fingerprinting verifies WAF presence only; it does not validate rule coverage or prevent application-level logic and configuration flaws.
Risk Assessment: Informational. A WAF presence should not be relied upon as a standalone mitigating control.

3.3 DNS Enumeration — [LOW]
Objective: Map authoritative DNS records, mail routing, and hosting infrastructure.
Execution:
nslookup medirozahospital.com
dig medirozahospital.com
dnsrecon -d medirozahospital.com
Observations & Findings:
nslookup and dig consistently resolve medirozahospital.com to 199.188.201.16.
dnsrecon enumerated authoritative SOA/NS records (dns1/dns2.namecheaphosting.com), MX mail exchangers (mx1–mx3-hosting.jellyfish.systems), SPF records, and a DMARC TXT record configured with p=none (monitoring mode only, offering no spoofing enforcement).
Risk Assessment: Low. Reveals hosting/mail topology; the permissive DMARC policy (p=none) warrants hardening.

3.4 Patient Portal Input and Error Handling — [MEDIUM]
Objective: Evaluate how the Patient Portal login form processes unexpected input and check for unsafe SQL query construction.
Execution: Manual input testing on the Patient Portal login interface using a single-quote test payload (admin'--) in the Username field.
Observations & Findings:
Submitting malformed input returned a visible PHP database warning:
Warning: mysqli_query(): You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '...' at line 1.
This confirms verbose error disclosure and strongly indicates unsanitized string concatenation in the authentication query. Whether full SQL injection data extraction or authentication bypass is achievable requires further controlled validation.
Risk Assessment: Medium. Exposes backend database technology and query structure while leaving a high-impact SQL injection question open.

3.5 Patient Reports Dashboard — [HIGH — NEEDS VALIDATION]
Objective: Determine what sensitive clinical data is accessible from the My Lab Reports dashboard view.
Execution: Manual navigation of the My Lab Reports dashboard following the Step 4 portal test.
Observations & Findings:
The dashboard lists three downloadable, password-protected pathology PDF reports (patient identifiers redacted in report evidence).
From the available screenshot evidence alone, the exact authentication path used to reach this view (a valid test session versus an authentication bypass) is not conclusively established.
Risk Assessment: High (Needs Validation). High confidentiality impact if per-user record ownership checks are absent; requires controlled two-account authorization retesting.

3.6 PDF Encryption and Password Cracking — [HIGH]
Objective: Assess the cryptographic and password strength protecting the three retrieved pathology PDF reports.
Execution: Extracted crackable PDF hashes (pdf...) using the NetworkWalks Hash Calculator and executed dictionary attacks via the NetworkWalks Password Cracker lab tool.
Observations & Findings:
All three independent files—patient_report_1.pdf (3.6 KB), patient_report_2.pdf (3.5 KB), and patient_report_3.pdf (3.6 KB)—yielded crackable hashes and had their passwords recovered within seconds via dictionary attack.
Successful recovery exposed confidential hospital pathology reports (patient identifiers, dates, and clinical results redacted in this report).
Risk Assessment: High. A 100% crack rate (3 of 3 files) demonstrates a systemic weak-password pattern across sensitive medical records.

3.7 Directory and Backup Review (/old/) — [CRITICAL]
Objective: Inspect the web root for exposed directories, legacy paths, and unreferenced server-side backup files.
Execution: Manual robots.txt and path review, discovering an open directory listing at https://medirozahospital.com/old/.
Observations & Findings:
Directory indexing is enabled under /old/, publicly exposing mediroza_db_backup_2019.sql (7 KB, last modified 2026-09-04 02:02, generated by Mediroza CMS 1.4.2 backup module for database mediroza_hr).
Schema inspection confirmed sensitive tables (individual record values redacted; schema and public availability verified):
staff: id, full_name, job_title, department, email, phone, national_id, monthly_salary_zar, date_joined
shareholders: shareholder name, ownership percentage, share count, and share class
Risk Assessment: Critical. Unauthenticated public access to a full HR and shareholder database backup required no exploitation beyond browsing an open directory.

4. Prioritized Remediation Roadmap
Priority
Category
Remediation Action
Target Timeframe
P0
Backup & Directory Hardening
Remove mediroza_db_backup_2019.sql from the web root; disable directory indexing site-wide; preserve and audit web access logs
Immediately
P1
Access Control & Authorization
Validate Patient Portal authentication and enforce strict server-side per-record ownership checks on all report listings and downloads
24–72 Hours
P1
Medical Document Protection
Eliminate weak PDF password practices; enforce authenticated per-user document delivery and reissue affected reports with high-entropy passwords
Within 7 Days
P2
Error Handling & SQL Hardening
Disable public PHP error display (display_errors = Off); log diagnostics server-side only; refactor queries to parameterized prepared statements
Within 7 Days
P3
Email Security & Retesting
Transition DMARC from p=none to p=quarantine or p=reject once mail flows are verified; conduct an independent post-remediation retest
Post-Remediation

Implementation Guidance
Backup & Directory Hardening: Delete exposed .sql backups from publicly reachable directories immediately, disable directory listing across the web server (Options -Indexes), store backups outside the web root with strong encryption and access controls, and rotate any credentials or secrets present in the exposed backup.
Access Control & Authorization: Enforce server-side session validation and per-record ownership verification on every patient report listing and file download request rather than relying on client-side navigation or session presence alone.
Medical Document Protection: Replace static or predictable PDF passwords with authenticated, role-verified document downloads; where file-level encryption is retained, enforce unique, high-entropy passwords.
Error Handling & Parameterized Queries: Set display_errors = Off in production PHP configurations, present generic error messages to users, log detailed diagnostics server-side, and convert all database queries to prepared statements with bound parameters.
Email Security & Recurring Testing: Upgrade the domain DMARC policy from p=none to p=quarantine or p=reject after validating SPF/DKIM alignment, and schedule a controlled verification retest following remediation.

5. Conclusion
This Week 4 NetworkWalks cybersecurity assessment against Mediroza General Hospital demonstrates how straightforward server misconfigurations—most notably a publicly indexed SQL database backup under /old/—combined with weak secondary controls (dictionary-crackable PDF passwords on pathology reports) can expose highly sensitive personal, clinical, and financial data without requiring an advanced exploit chain. Findings in this report are deliberately separated into demonstrated evidence and items requiring controlled validation, and immediate execution of the P0 and P1 remediations is strongly advised prior to further testing or ongoing production operation.
