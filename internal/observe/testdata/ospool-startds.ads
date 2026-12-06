[
  Name = "slot1@glidein_1_100@node1.site-a.example.edu"; Machine = "node1.site-a.example.edu";
  GLIDEIN_Site = "SiteA"; GLIDEIN_ResourceName = "SiteA-CE1"; OpSysAndVer = "AlmaLinux9";
  CondorVersion = "$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 $"; OSG_OS_KERNEL = "5.14.0-570.el9.x86_64";
  Arch = "X86_64"; TotalCpus = 8; SlotType = "Partitionable"
]

[
  Name = "slot1_1@glidein_1_100@node1.site-a.example.edu"; Machine = "node1.site-a.example.edu";
  GLIDEIN_Site = "SiteA"; GLIDEIN_ResourceName = "SiteA-CE1"; OpSysAndVer = "AlmaLinux9";
  CondorVersion = "$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 $"; OSG_OS_KERNEL = "5.14.0-570.el9.x86_64";
  Arch = "X86_64"; TotalCpus = 8; SlotType = "Dynamic"
]

[
  Name = "slot1_2@glidein_1_100@node1.site-a.example.edu"; Machine = "node1.site-a.example.edu";
  GLIDEIN_Site = "SiteA"; GLIDEIN_ResourceName = "SiteA-CE1"; OpSysAndVer = "AlmaLinux9";
  CondorVersion = "$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 $"; OSG_OS_KERNEL = "5.14.0-570.el9.x86_64";
  Arch = "X86_64"; TotalCpus = 8; SlotType = "Dynamic"
]

[
  Name = "slot1@glidein_2_200@node2.site-a.example.edu"; Machine = "node2.site-a.example.edu";
  GLIDEIN_Site = "SiteA"; GLIDEIN_ResourceName = "SiteA-CE1"; OpSysAndVer = "AlmaLinux9";
  CondorVersion = "$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 $"; OSG_OS_KERNEL = "5.14.0-570.el9.x86_64";
  Arch = "X86_64"; TotalCpus = 16.0; SlotType = "Partitionable"
]

[
  Name = "slot1@node3.site-b.example.edu"; Machine = "node3.site-b.example.edu";
  GLIDEIN_Site = "SiteB"; GLIDEIN_ResourceName = "SiteB-CE"; OpSysAndVer = "CentOS7";
  CondorVersion = "$CondorVersion: 23.10.36 2026-01-01 BuildID: 2 $"; OSG_OS_KERNEL = "3.10.0-1160.el7.x86_64";
  Arch = "X86_64"; TotalCpus = 4; SlotType = "Static"
]

[
  Name = "slot2@node3.site-b.example.edu"; Machine = "node3.site-b.example.edu";
  GLIDEIN_Site = "SiteB"; GLIDEIN_ResourceName = "SiteB-CE"; OpSysAndVer = "CentOS7";
  CondorVersion = "$CondorVersion: 23.10.36 2026-01-01 BuildID: 2 $"; OSG_OS_KERNEL = "3.10.0-1160.el7.x86_64";
  Arch = "X86_64"; TotalCpus = 4; SlotType = "Static"
]

[
  Name = "slot1@local.example.edu"; Machine = "local.example.edu"; OpSysAndVer = "Ubuntu24";
  CondorVersion = "$CondorVersion: 25.0.1 2025-01-01 BuildID: 3 $"; Arch = "aarch64"; TotalCpus = 2
]
