/* ============================================================================
 * PSCyberAgent — Synthetic data layer
 * All data is fictional and for simulation / education only.
 * Organization: palaya.net
 * ==========================================================================*/

const ORG = {
  name: "palaya.net",
  domain: "PALAYA",
  forest: "palaya.net",
  dc: "DC01.palaya.net",
};

/* ----------------------------------------------------------------------------
 * PowerShell cyber toolsets the operator can select.
 * `payloadRef` points at the real upstream project for reference only.
 * --------------------------------------------------------------------------*/
const TOOLSETS = [
  {
    id: "adrecon",
    name: "ADRecon",
    category: "AD Recon",
    lang: "PowerShell",
    payloadRef: "https://github.com/adrecon/ADRecon",
    entry: "Invoke-ADRecon",
    desc: "Active Directory data extraction & reporting (users, groups, GPOs, trusts, ACLs).",
    findingsKey: "adrecon",
  },
  {
    id: "adpeas",
    name: "adPEAS",
    category: "AD Privesc Enum",
    lang: "PowerShell",
    payloadRef: "https://github.com/61106960/adPEAS",
    entry: "Invoke-adPEAS",
    desc: "Automated AD enumeration: delegation, ADCS, GPO abuse, credential exposure.",
    findingsKey: "adpeas",
  },
  {
    id: "privesccheck",
    name: "PrivescCheck",
    category: "Local Privesc",
    lang: "PowerShell",
    payloadRef: "https://github.com/itm4n/PrivescCheck",
    entry: "Invoke-PrivescCheck",
    desc: "Local Windows privilege escalation surface enumeration.",
    findingsKey: "privesccheck",
  },
  {
    id: "powerview",
    name: "PowerView",
    category: "AD Recon",
    lang: "PowerShell",
    payloadRef: "https://github.com/PowerShellMafia/PowerSploit",
    entry: "Get-DomainUser / Find-InterestingDomainAcl",
    desc: "Situational awareness & ACL hunting across the domain.",
    findingsKey: "powerview",
  },
  {
    id: "powerup",
    name: "PowerUp",
    category: "Local Privesc",
    lang: "PowerShell",
    payloadRef: "https://github.com/PowerShellMafia/PowerSploit",
    entry: "Invoke-AllChecks",
    desc: "Common Windows privilege escalation vectors (services, registry, paths).",
    findingsKey: "powerup",
  },
  {
    id: "pingcastle",
    name: "PingCastle (PS wrap)",
    category: "AD Risk Scoring",
    lang: "PowerShell",
    payloadRef: "https://github.com/vletoux/pingcastle",
    entry: "Invoke-PingCastleHealthCheck",
    desc: "AD maturity / risk scoring across Stale, Privileged, Trusts, Anomalies.",
    findingsKey: "pingcastle",
  },
];

/* ----------------------------------------------------------------------------
 * LLM models that can drive the agentic reasoning loop.
 * Pricing is illustrative ($ per 1M tokens), used only for cost simulation.
 * --------------------------------------------------------------------------*/
const MODELS = [
  { id: "claude-opus-4-8",   name: "Claude Opus 4.8",   vendor: "Anthropic", hosting: "cloud", ctx: 200000, in: 15.0, out: 75.0, speed: 0.9 },
  { id: "claude-sonnet-4-6", name: "Claude Sonnet 4.6", vendor: "Anthropic", hosting: "cloud", ctx: 200000, in: 3.0,  out: 15.0, speed: 1.4 },
  { id: "gpt-4o",            name: "OpenAI GPT-4o",     vendor: "OpenAI",    hosting: "cloud", ctx: 128000, in: 5.0,  out: 15.0, speed: 1.3 },
  { id: "deepseek-r1",       name: "DeepSeek-R1",       vendor: "DeepSeek",  hosting: "cloud", ctx: 64000,  in: 0.55, out: 2.19, speed: 1.0 },
  { id: "llama-3.1-70b",     name: "Llama 3.1 70B",     vendor: "Meta",      hosting: "local", ctx: 128000, in: 0.0,  out: 0.0,  speed: 0.7 },
  { id: "qwen2.5-32b",       name: "Qwen2.5 32B",       vendor: "Alibaba",   hosting: "local", ctx: 32000,  in: 0.0,  out: 0.0,  speed: 0.8 },
];

/* ----------------------------------------------------------------------------
 * Severity model
 * --------------------------------------------------------------------------*/
const SEVERITY = {
  Critical: { weight: 10, color: "#ff3b5c" },
  High:     { weight: 7,  color: "#ff8c42" },
  Medium:   { weight: 4,  color: "#ffd23f" },
  Low:      { weight: 1,  color: "#3ad1ff" },
};

/* ----------------------------------------------------------------------------
 * Synthetic findings keyed by toolset. Each finding carries everything the
 * agent needs to reason about and to generate mitigations.
 *
 * resolution:
 *   "auto"   -> remediation script fully fixes it
 *   "kb"     -> requires a Windows KB / patch install
 *   "human"  -> requires human approval (change window, DA action, etc.)
 *   "partial"-> mitigation reduces risk but a residual finding remains next loop
 * --------------------------------------------------------------------------*/
const FINDINGS_DB = {
  adrecon: [
    {
      id: "ADR-001", title: "Kerberoastable service accounts with weak crypto",
      severity: "Critical", attack: "T1558.003", asset: "svc_sql@palaya.net (+4 SPNs)",
      desc: "5 service accounts expose SPNs and accept RC4 (etype 23) tickets; passwords unchanged >720 days.",
      resolution: "auto",
    },
    {
      id: "ADR-002", title: "AS-REP roastable accounts (no preauth)",
      severity: "High", attack: "T1558.004", asset: "j.doe, legacy_app",
      desc: "DONT_REQ_PREAUTH set on 2 accounts, enabling offline AS-REP cracking.",
      resolution: "auto",
    },
    {
      id: "ADR-003", title: "Unconstrained delegation on non-DC host",
      severity: "Critical", attack: "T1558 / S4U", asset: "APP07.palaya.net",
      desc: "TRUSTED_FOR_DELEGATION on a member server allows TGT capture and impersonation.",
      resolution: "human",
    },
    {
      id: "ADR-004", title: "krbtgt password age 1,840 days",
      severity: "High", attack: "T1558.001", asset: "krbtgt",
      desc: "Golden-ticket exposure window is wide open; krbtgt never rotated post-breach baseline.",
      resolution: "human",
    },
    {
      id: "ADR-005", title: "Weak domain password policy",
      severity: "Medium", attack: "T1110", asset: "Default Domain Policy",
      desc: "Min length 6, no lockout threshold, complexity disabled for 1 fine-grained policy.",
      resolution: "auto",
    },
    {
      id: "ADR-006", title: "LAPS not deployed on 142 workstations",
      severity: "Medium", attack: "T1078", asset: "OU=Workstations",
      desc: "Local admin password reuse likely; no per-host randomization.",
      resolution: "partial",
    },
  ],
  adpeas: [
    {
      id: "PEAS-001", title: "ADCS ESC1 — enrollee-supplies-subject + client auth",
      severity: "Critical", attack: "T1649", asset: "Template: PALAYA-WebServer",
      desc: "Low-priv users can enroll a cert specifying arbitrary SAN -> domain admin impersonation.",
      resolution: "auto",
    },
    {
      id: "PEAS-002", title: "ADCS ESC8 — NTLM relay to HTTP enrollment",
      severity: "Critical", attack: "T1649 / T1557", asset: "CA01.palaya.net /certsrv",
      desc: "Web enrollment over HTTP without EPA enables relay of machine accounts to the CA.",
      resolution: "kb",
    },
    {
      id: "PEAS-003", title: "DCSync rights granted to non-tier0 group",
      severity: "Critical", attack: "T1003.006", asset: "Group: HelpDesk-Ops",
      desc: "Replicating Directory Changes (All) granted on the domain head to a helpdesk group.",
      resolution: "human",
    },
    {
      id: "PEAS-004", title: "GPO with modifiable rights for authenticated users",
      severity: "High", attack: "T1484.001", asset: "GPO: Workstation-Baseline",
      desc: "Authenticated Users hold WriteDACL allowing immediate scheduled-task push.",
      resolution: "auto",
    },
    {
      id: "PEAS-005", title: "Cleartext credentials in SYSVOL scripts",
      severity: "High", attack: "T1552.001", asset: "\\\\palaya.net\\SYSVOL\\...\\map.vbs",
      desc: "Hardcoded service account password discovered in a logon script.",
      resolution: "auto",
    },
  ],
  privesccheck: [
    {
      id: "PRV-001", title: "Unquoted service path with writable directory",
      severity: "High", attack: "T1574.009", asset: "Service: PalayaUpdater",
      desc: "Path C:\\Program Files\\Palaya Agent\\svc.exe unquoted; C:\\ writable by Users.",
      resolution: "auto",
    },
    {
      id: "PRV-002", title: "Modifiable service binary",
      severity: "Critical", attack: "T1543.003", asset: "Service: TelemetrySvc",
      desc: "Users have WRITE_DAC on the service binary, enabling SYSTEM code execution.",
      resolution: "auto",
    },
    {
      id: "PRV-003", title: "AlwaysInstallElevated enabled",
      severity: "Critical", attack: "T1548.002", asset: "HKLM+HKCU policy",
      desc: "MSI packages install as SYSTEM regardless of caller; trivial local privesc.",
      resolution: "auto",
    },
    {
      id: "PRV-004", title: "Autologon credentials in registry",
      severity: "High", attack: "T1552.002", asset: "Winlogon",
      desc: "DefaultPassword stored in cleartext under Winlogon for kiosk account.",
      resolution: "auto",
    },
    {
      id: "PRV-005", title: "Missing patch — PrintNightmare (CVE-2021-34527)",
      severity: "Critical", attack: "T1068", asset: "PRINT01.palaya.net",
      desc: "Spooler exploitable; host missing KB5005010.",
      resolution: "kb",
    },
    {
      id: "PRV-006", title: "Insecure file permissions on scheduled task",
      severity: "Medium", attack: "T1053.005", asset: "Task: \\Palaya\\Maint",
      desc: "Task action script is world-writable and runs as SYSTEM.",
      resolution: "auto",
    },
  ],
  powerview: [
    {
      id: "PV-001", title: "Interesting ACL — GenericAll over Domain Admins",
      severity: "Critical", attack: "T1222 / T1098", asset: "user: contractor_a -> Domain Admins",
      desc: "Non-admin principal holds GenericAll on the Domain Admins group object.",
      resolution: "auto",
    },
    {
      id: "PV-002", title: "Privileged users with SPN (kerberoast surface)",
      severity: "High", attack: "T1558.003", asset: "2 Domain Admins w/ SPN",
      desc: "Tier-0 accounts carry SPNs, combining privilege with offline-crackable tickets.",
      resolution: "human",
    },
    {
      id: "PV-003", title: "Stale privileged accounts (no logon >180d)",
      severity: "Medium", attack: "T1078", asset: "5 enabled tier-0 accounts",
      desc: "Dormant privileged accounts remain enabled and unmonitored.",
      resolution: "auto",
    },
  ],
  powerup: [
    {
      id: "PU-001", title: "Writable %PATH% directory precedes system32",
      severity: "High", attack: "T1574.007", asset: "C:\\tools (in PATH)",
      desc: "DLL/binary planting opportunity ahead of legitimate resolution.",
      resolution: "auto",
    },
    {
      id: "PU-002", title: "Service with weak registry permissions",
      severity: "High", attack: "T1574.011", asset: "Service: PalayaCache",
      desc: "Users can modify ImagePath via registry, redirecting to attacker binary.",
      resolution: "auto",
    },
  ],
  pingcastle: [
    {
      id: "PC-001", title: "Domain functional level 2012R2",
      severity: "Medium", attack: "—", asset: "palaya.net",
      desc: "Legacy DFL blocks modern Kerberos armoring and PKINIT hardening.",
      resolution: "human",
    },
    {
      id: "PC-002", title: "Anonymous LDAP / null session permitted",
      severity: "High", attack: "T1087.002", asset: "DC01.palaya.net",
      desc: "Anonymous enumeration of users and groups is allowed.",
      resolution: "auto",
    },
    {
      id: "PC-003", title: "SMBv1 still enabled on 11 servers",
      severity: "High", attack: "T1210", asset: "11 member servers",
      desc: "Legacy SMBv1 increases lateral-movement and ransomware blast radius.",
      resolution: "kb",
    },
  ],
};

/* ----------------------------------------------------------------------------
 * Raw synthetic toolset output (what the "weaponized" script would emit).
 * Used in the console / raw-output viewer to look authentic.
 * --------------------------------------------------------------------------*/
const RAW_OUTPUT_SAMPLES = {
  adrecon: `[*] ADRecon v1.x  Target: palaya.net  DC: DC01.palaya.net
[*] Collecting Forest/Domain/Trust/Users/Groups/GPOs/ACLs ...
[+] Users           : 4,182   (Enabled: 3,901)
[+] Computers       : 1,640
[+] SPN accounts    : 23      (RC4-only: 5)   <-- Kerberoast surface
[+] DONT_REQ_PREAUTH: 2                       <-- AS-REP roast
[+] Unconstrained   : APP07$  (non-DC)        <-- delegation abuse
[+] krbtgt pwdLastSet: 2021-06-08 (1840 days)
[!] PasswordPolicy  : MinLen=6  Lockout=0  Complexity=Off(FGPP)`,
  adpeas: `[*] adPEAS  module=adcs,delegation,creds,gpo
[+] ADCS  CA01\\PALAYA-WebServer : ENROLLEE_SUPPLIES_SUBJECT + ClientAuth  => ESC1
[+] ADCS  /certsrv over HTTP, EPA=off                                       => ESC8
[+] ACL   HelpDesk-Ops -> DS-Replication-Get-Changes-All                    => DCSync
[+] GPO   Workstation-Baseline : Authenticated Users = WriteDACL
[+] CRED  SYSVOL\\scripts\\map.vbs : net use ... /user:svc_map P@ssw0rd2019`,
  privesccheck: `[*] PrivescCheck  mode=extended
[HIGH]  Services.Unquoted        PalayaUpdater    C:\\Program Files\\Palaya Agent\\svc.exe
[CRIT]  Services.Permissions     TelemetrySvc     WRITE_DAC for BUILTIN\\Users
[CRIT]  Registry.AlwaysInstall   HKLM+HKCU        = 1
[HIGH]  Creds.Autologon          Winlogon         DefaultPassword set
[CRIT]  Patches.Missing          KB5005010        PrintNightmare`,
  powerview: `[*] PowerView  Find-InterestingDomainAcl
[+] contractor_a  GenericAll  ->  CN=Domain Admins
[+] 2 Domain Admins with servicePrincipalName set
[+] 5 enabled tier-0 accounts, lastLogon > 180 days`,
  powerup: `[*] PowerUp  Invoke-AllChecks
[+] Modifiable PATH entry : C:\\tools  (precedes C:\\Windows\\System32)
[+] Service PalayaCache   : weak registry ACL on ImagePath`,
  pingcastle: `[*] PingCastle HealthCheck  Score: 75/100 (higher=worse)
[+] Anomalies : Anonymous LDAP allowed
[+] StaleObj  : SMBv1 enabled on 11 servers
[+] Trusts    : DFL = Windows2012R2`,
};

/* ----------------------------------------------------------------------------
 * Mitigation generators. Given a finding, produce the artifact set the agent
 * would synthesize: Sigma, YARA, Nuclei, PowerShell remediation, attack path.
 * Kept compact but realistic.
 * --------------------------------------------------------------------------*/
function genSigma(f) {
  return `title: ${f.title}
id: ${f.id.toLowerCase()}-sigma
status: experimental
description: Detect exploitation of ${f.id} (${f.attack})
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID:
      - 4769   # Kerberos service ticket
      - 4662   # operation on object
    TargetAsset: '${(f.asset||"").split(" ")[0]}'
  condition: selection
falsepositives:
  - Legitimate administrative activity
level: ${f.severity.toLowerCase()}
tags:
  - attack.${(f.attack||"").toLowerCase()}
  - org.palaya`;
}

function genYara(f) {
  const tag = f.id.replace(/-/g, "_");
  return `rule PSCyberAgent_${tag}
{
    meta:
        author = "PSCyberAgent (palaya.net)"
        finding = "${f.id}"
        attck = "${f.attack}"
        severity = "${f.severity}"
    strings:
        $a = "${(f.asset||"").split(" ")[0]}" ascii wide nocase
        $b = "${f.attack}" ascii wide
    condition:
        any of them
}`;
}

function genNuclei(f) {
  return `id: ${f.id.toLowerCase()}-nuclei
info:
  name: ${f.title}
  author: pscyberagent
  severity: ${f.severity.toLowerCase()}
  tags: ad,palaya,${(f.attack||"").toLowerCase()}
  description: Validates ${f.id} on ${ORG.domain} assets.
requests:
  - method: GET
    path:
      - "{{BaseURL}}/healthcheck/${f.id.toLowerCase()}"
    matchers:
      - type: word
        words:
          - "VULNERABLE"`;
}

function genRemediation(f) {
  const scripts = {
    "ADR-001": `# Rotate kerberoastable SPN account passwords + enforce AES
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties msDS-SupportedEncryptionTypes |
  ForEach-Object {
    Set-ADAccountPassword $_ -NewPassword (New-RandomGmsaPassword) -Reset
    Set-ADUser $_ -Replace @{ 'msDS-SupportedEncryptionTypes' = 0x18 }  # AES128+AES256 only
  }`,
    "ADR-002": `# Remove AS-REP roast exposure (require preauth)
'j.doe','legacy_app' | ForEach-Object {
  Set-ADAccountControl -Identity $_ -DoesNotRequirePreAuth $false
}`,
    "ADR-005": `# Harden default domain password policy
Set-ADDefaultDomainPasswordPolicy -Identity palaya.net `+"`"+`
  -MinPasswordLength 14 -ComplexityEnabled $true `+"`"+`
  -LockoutThreshold 5 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00`,
    "PEAS-001": `# Remediate ADCS ESC1 on PALAYA-WebServer template
certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
Set-CATemplate -Name 'PALAYA-WebServer' -RemoveFlag ENROLLEE_SUPPLIES_SUBJECT
Set-CATemplate -Name 'PALAYA-WebServer' -ManagerApproval $true`,
    "PEAS-004": `# Remove WriteDACL for Authenticated Users on GPO
$gpo = Get-GPO -Name 'Workstation-Baseline'
$acl = Get-Acl "AD:CN={$($gpo.Id)},CN=Policies,CN=System,DC=palaya,DC=net"
$acl.Access | Where-Object {$_.IdentityReference -eq 'NT AUTHORITY\\Authenticated Users' -and $_.ActiveDirectoryRights -match 'WriteDacl'} |
  ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
Set-Acl "AD:CN={$($gpo.Id)},CN=Policies,CN=System,DC=palaya,DC=net" $acl`,
    "PEAS-005": `# Purge cleartext creds from SYSVOL + rotate exposed account
Remove-Item '\\\\palaya.net\\SYSVOL\\palaya.net\\scripts\\map.vbs' -Force
Set-ADAccountPassword svc_map -Reset -NewPassword (New-RandomGmsaPassword)`,
    "PRV-001": `# Quote the service binary path
$svc = 'PalayaUpdater'
$bin = (Get-CimInstance Win32_Service -Filter "Name='$svc'").PathName
sc.exe config $svc binPath= ('"{0}"' -f $bin.Trim('"'))`,
    "PRV-002": `# Restore secure ACL on service binary
$bin = (Get-CimInstance Win32_Service -Filter "Name='TelemetrySvc'").PathName.Trim('"')
icacls $bin /reset
icacls $bin /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "Users:RX"`,
    "PRV-003": `# Disable AlwaysInstallElevated
Remove-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' AlwaysInstallElevated -EA 0
Remove-ItemProperty 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' AlwaysInstallElevated -EA 0`,
    "PRV-004": `# Remove cleartext autologon
'DefaultPassword','AutoAdminLogon' | ForEach-Object {
  Remove-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' $_ -EA 0
}`,
    "PRV-005": `# PrintNightmare — disable Spooler where not needed + stage KB
Stop-Service Spooler; Set-Service Spooler -StartupType Disabled
# KB5005010 installation handled by patch stage`,
    "PV-001": `# Remove GenericAll abuse over Domain Admins
$dn = (Get-ADGroup 'Domain Admins').DistinguishedName
$acl = Get-Acl "AD:$dn"
$acl.Access | Where-Object {$_.IdentityReference -match 'contractor_a'} | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
Set-Acl "AD:$dn" $acl`,
    "PC-002": `# Disable anonymous LDAP / null sessions
Set-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,$((Get-ADRootDSE).configurationNamingContext)" `+"`"+`
  -Replace @{ dSHeuristics = '0000000' }`,
    "PEAS-006": `# Remediate ADCS ESC2 (Any Purpose EKU) revealed after ESC1 fix
Set-CATemplate -Name 'PALAYA-Authentication' -RemoveEku '2.5.29.37.0'  # drop Any-Purpose
Set-CATemplate -Name 'PALAYA-Authentication' -AddEku '1.3.6.1.5.5.7.3.2'  # client auth only
Set-CATemplate -Name 'PALAYA-Authentication' -ManagerApproval $true`,
  };
  return scripts[f.id] || `# Auto-generated remediation for ${f.id} (${f.attack})
# Target: ${f.asset}
Write-Host "Applying hardening for ${f.id} ..." -ForegroundColor Cyan
# 1) Back up current state  2) Apply control  3) Validate
Invoke-PalayaHardening -Finding '${f.id}' -Backup -Validate`;
}

function genAttackPath(f) {
  const paths = {
    "ADR-001": "Request TGS for SPN -> extract RC4 hash -> offline crack (hashcat -m 13100) -> svc_sql -> lateral to SQL hosts.",
    "ADR-003": "Coerce DC auth (PetitPotam) -> capture TGT on APP07 -> S4U2self/proxy -> DCSync -> Domain Admin.",
    "PEAS-001": "Enroll PALAYA-WebServer cert with SAN=Administrator -> PKINIT -> request NTLM -> full DA.",
    "PEAS-003": "Use HelpDesk-Ops member -> DRSUAPI DCSync -> dump krbtgt -> Golden Ticket persistence.",
    "PRV-002": "Rewrite TelemetrySvc binary -> restart service -> SYSTEM shell -> token theft -> domain creds.",
    "PRV-005": "Trigger Spooler RPC (RpcAddPrinterDriverEx) -> load attacker DLL as SYSTEM -> local admin.",
    "PV-001": "Add self to Domain Admins via GenericAll -> establish persistence -> forest compromise.",
    "PEAS-006": "Abuse Any-Purpose EKU template -> issue cert valid for client auth -> PKINIT as any principal -> DA.",
  };
  return paths[f.id] || `Chain ${f.attack} on ${f.asset} -> escalate -> persist. (Red-team validation only.)`;
}

function genMitigation(f) {
  const needsKb = f.resolution === "kb";
  return {
    sigma: genSigma(f),
    yara: genYara(f),
    nuclei: genNuclei(f),
    remediation: genRemediation(f),
    attackPath: genAttackPath(f),
    kb: needsKb ? (f.id === "PRV-005" ? "KB5005010" : f.id === "PEAS-002" ? "KB5014754 (PKI EPA)" : "KB4012598 (SMBv1)") : null,
  };
}

/* ----------------------------------------------------------------------------
 * Per-finding metadata:
 *   behavior  — how the remediation behaves across loop iterations:
 *      auto    : fixed on first apply
 *      flaky   : first apply FAILS (locked/denied), succeeds a later iteration
 *      regress : fixed, then drifts back (GPO/config re-applies), then re-fixed
 *      partial : severity reduced first, fully fixed a later iteration
 *      kb      : requires patch + reboot, verified a later iteration
 *      human   : requires human approval (never auto-fixed)
 *      reveals : auto-fixed, and fixing it uncovers a hidden finding
 *   oldValue  — the vulnerable / misconfigured value (before)
 *   fixedValue— the secured value the remediation script applies (after)
 *   reveals   — id of a hidden finding uncovered once this one is fixed
 * --------------------------------------------------------------------------*/
const FINDING_META = {
  "ADR-001": { behavior: "auto",
    old:   `msDS-SupportedEncryptionTypes = 0x4 (RC4_HMAC)\n5 SPN accounts · pwdLastSet > 720 days\nsvc_sql, svc_web, svc_bkp, svc_mon, svc_etl`,
    fixed: `msDS-SupportedEncryptionTypes = 0x18 (AES128+AES256)\nRC4 disabled · passwords rotated to 64-char gMSA` },
  "ADR-002": { behavior: "auto",
    old:   `userAccountControl: DONT_REQ_PREAUTH (0x400000) set\naccounts: j.doe, legacy_app`,
    fixed: `userAccountControl: DONT_REQ_PREAUTH cleared\nKerberos pre-authentication required` },
  "ADR-003": { behavior: "human",
    old:   `APP07$ userAccountControl: TRUSTED_FOR_DELEGATION (0x80000)`,
    fixed: `pending human approval — remove flag + add to Protected Users (change window)` },
  "ADR-004": { behavior: "human",
    old:   `krbtgt pwdLastSet = 2021-06-08 (1840 days)`,
    fixed: `pending human approval — double krbtgt reset, 2 passes, 10h apart` },
  "ADR-005": { behavior: "regress",
    old:   `MinPasswordLength=6 · LockoutThreshold=0 · ComplexityEnabled=False`,
    fixed: `MinPasswordLength=14 · LockoutThreshold=5 · ComplexityEnabled=True` },
  "ADR-006": { behavior: "partial",
    old:   `LAPS absent on 142 workstations · local admin pwd reuse`,
    fixed: `LAPS deployed fleet-wide · per-host randomized 30-day rotation` },

  "PEAS-001": { behavior: "reveals", reveals: "PEAS-006",
    old:   `Template PALAYA-WebServer:\n  ENROLLEE_SUPPLIES_SUBJECT = 1\n  pkiExtendedKeyUsage = Client Authentication\n  ManagerApproval = 0`,
    fixed: `ENROLLEE_SUPPLIES_SUBJECT = 0\nManagerApproval = 1 (CA manager sign-off)` },
  "PEAS-002": { behavior: "kb",
    old:   `/certsrv enrollment over HTTP · EPA = Off · relay possible`,
    fixed: `HTTPS enforced · Extended Protection for Auth = Required (KB5014754)` },
  "PEAS-003": { behavior: "human",
    old:   `HelpDesk-Ops -> DS-Replication-Get-Changes-All on DC=palaya,DC=net`,
    fixed: `pending human approval — remove replication ACE from non-Tier0 group` },
  "PEAS-004": { behavior: "auto",
    old:   `ACE: NT AUTHORITY\\Authenticated Users -> WriteDacl on GPO Workstation-Baseline`,
    fixed: `WriteDacl ACE removed · GPO delegation restored to Tier-0` },
  "PEAS-005": { behavior: "auto",
    old:   `SYSVOL\\scripts\\map.vbs: net use ... /user:svc_map P@ssw0rd2019`,
    fixed: `script removed from SYSVOL · svc_map password rotated` },
  "PEAS-006": { behavior: "auto", hidden: true, toolsetId: "adpeas", findingsKey: "adpeas",
    old:   `Template PALAYA-Authentication: EKU = Any Purpose (2.5.29.37.0)`,
    fixed: `EKU restricted to Client Authentication · ManagerApproval = 1` },

  "PRV-001": { behavior: "auto",
    old:   `ImagePath = C:\\Program Files\\Palaya Agent\\svc.exe   (unquoted)`,
    fixed: `ImagePath = "C:\\Program Files\\Palaya Agent\\svc.exe" (quoted)` },
  "PRV-002": { behavior: "flaky",
    old:   `svc.exe DACL: BUILTIN\\Users:(M)  [WRITE_DAC]`,
    fixed: `svc.exe DACL: SYSTEM:(F) Administrators:(F) Users:(RX)` },
  "PRV-003": { behavior: "regress",
    old:   `HKLM & HKCU \\...\\Installer\\AlwaysInstallElevated = 1`,
    fixed: `AlwaysInstallElevated removed (0) on HKLM & HKCU` },
  "PRV-004": { behavior: "auto",
    old:   `Winlogon\\DefaultPassword = "Kiosk2021!" · AutoAdminLogon = 1`,
    fixed: `DefaultPassword removed · AutoAdminLogon = 0` },
  "PRV-005": { behavior: "kb",
    old:   `Spooler running · KB5005010 missing (CVE-2021-34527)`,
    fixed: `KB5005010 installed · Spooler hardened / PackagePointAndPrint restricted` },
  "PRV-006": { behavior: "partial",
    old:   `Task \\Palaya\\Maint script world-writable (Everyone:M), runs as SYSTEM`,
    fixed: `script ACL hardened (SYSTEM/Admins only) · task principal scoped` },

  "PV-001": { behavior: "flaky",
    old:   `contractor_a -> GenericAll on CN=Domain Admins`,
    fixed: `GenericAll ACE removed · object ACL restored to baseline` },
  "PV-002": { behavior: "human",
    old:   `2 Domain Admins carry servicePrincipalName (kerberoastable Tier-0)`,
    fixed: `pending human approval — move SPNs to gMSA, strip from Tier-0` },
  "PV-003": { behavior: "auto",
    old:   `5 enabled Tier-0 accounts · lastLogon > 180 days`,
    fixed: `stale Tier-0 accounts disabled · moved to Disabled-Tier0 OU` },

  "PU-001": { behavior: "auto",
    old:   `%PATH% contains C:\\tools (Users:W) ahead of System32`,
    fixed: `C:\\tools removed from machine PATH · ACL hardened` },
  "PU-002": { behavior: "auto",
    old:   `PalayaCache service: Users hold KEY_SET_VALUE on ImagePath`,
    fixed: `registry ACL restored: SYSTEM/Admins write only` },

  "PC-001": { behavior: "human",
    old:   `Domain functional level = Windows2012R2`,
    fixed: `pending human approval — raise DFL to 2016+ (forest-wide change)` },
  "PC-002": { behavior: "auto",
    old:   `dsHeuristics: anonymous LDAP bind allowed`,
    fixed: `dsHeuristics = 0000000 · anonymous bind disabled` },
  "PC-003": { behavior: "kb",
    old:   `SMBv1 enabled on 11 member servers`,
    fixed: `SMBv1 feature removed (KB4012598) · SMB signing enforced` },
};

/* Hidden findings — not present at first scan; injected when their trigger is fixed */
const HIDDEN_FINDINGS = {
  "PEAS-006": {
    id: "PEAS-006", title: "ADCS ESC2 — Any Purpose EKU template",
    severity: "Critical", attack: "T1649", asset: "Template: PALAYA-Authentication",
    desc: "Uncovered after ESC1 fix: a second template grants an Any-Purpose EKU, equally abusable for DA impersonation.",
    resolution: "auto",
  },
};

// Merge metadata onto the canonical finding objects
(function mergeMeta() {
  const apply = (f) => {
    const m = FINDING_META[f.id]; if (!m) return;
    f.behavior = m.behavior; f.oldValue = m.old; f.fixedValue = m.fixed;
    if (m.reveals) f.reveals = m.reveals;
  };
  Object.values(FINDINGS_DB).forEach((arr) => arr.forEach(apply));
  Object.values(HIDDEN_FINDINGS).forEach(apply);
})();

/* High-level processes each workflow stage initiates (shown when a stage is clicked) */
const STAGE_PROCESSES = {
  init: [
    "Spin up PSCA runspace (PSVersion, ExecutionPolicy=Bypass)",
    "Load selected toolset manifests",
    "Resolve target forest / domain (palaya.net)",
    "Build candidate check set (+ stage latent findings)",
  ],
  weaponize: [
    "Import original toolset payload (Import-Module)",
    "Attach agentic shims: autonomous-collect, json-emit, agent-feedback",
    "Reference upstream payload for provenance",
    "Register remediate + verify capabilities",
  ],
  recon: [
    "Invoke weaponized toolset CLI against target",
    "Collect AD/host data (users, ACLs, GPOs, services, certs)",
    "Capture STDOUT / STDERR (retry transient WinRM failures)",
    "Inject revealed / drifted findings from prior loop",
    "Emit normalized JSON to the agent",
  ],
  analyze: [
    "Craft analysis prompt from toolset output (+ prior residuals)",
    "Send request to the selected LLM",
    "Receive risk / finding / business-impact reply",
    "Triage & rank findings (severity, ATT&CK technique)",
  ],
  mitigate: [
    "Generate Sigma detection rules",
    "Generate YARA rules",
    "Generate Nuclei templates",
    "Synthesize PowerShell remediation scripts",
    "Map red-team attack paths (eval) + attach KB references",
  ],
  apply: [
    "Invoke remediation scripts (Apply-PSCAMitigation)",
    "Install KBs / stage patches (PSWindowsUpdate)",
    "Deploy detections (Sigma→SIEM, YARA→EDR, Nuclei→scanner)",
    "Open change tickets for human-gated items",
    "Capture script output / errors for feedback",
  ],
  rescan: [
    "Re-run weaponized toolsets (-VerifyOnly)",
    "Verify each finding fixed / reduced",
    "Detect config drift on previously-fixed controls",
    "Queue revealed sibling findings",
    "Feed residuals + errors into the next iteration",
  ],
  __end: [
    "Evaluate stop condition (all fixed / human-gated / max iterations)",
    "Compile session report (findings, mitigations, before/after)",
    "Hand off residual + human-gated items to the operator",
  ],
};

// Expose for non-module usage
window.PSCA_DATA = {
  ORG, TOOLSETS, MODELS, SEVERITY, FINDINGS_DB, RAW_OUTPUT_SAMPLES,
  HIDDEN_FINDINGS, FINDING_META, STAGE_PROCESSES, genMitigation,
};
