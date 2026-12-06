[
  Name = "ce1.example.org"; Machine = "ce1.example.org"; MyType = "Scheduler";
  MyAddress = "<192.0.2.10:9619?addrs=192.0.2.10-9619&alias=ce1.example.org&noUDP&sock=schedd_1_a>";
  CollectorHost = "ce1.example.org:9619";
  CondorVersion = "$CondorVersion: 25.15.16 2026-11-26 BuildID: 984621 PackageID: 25.15.16-1 $";
  CondorPlatform = "$CondorPlatform: x86_64_AlmaLinux9 $";
  HTCondorCEVersion = "25.7.0";
  OSG_Resource = "EXAMPLE-CE1"; OSG_ResourceGroup = "EXAMPLE"; OSG_BatchSystems = "SLURM"; OSG_HOSTED_CE = true
]

[
  Name = "CE2.Example.org"; Machine = "ce2.example.org"; MyType = "Scheduler";
  MyAddress = "<192.0.2.11:9620?sock=schedd_2_b>";
  CondorVersion = "$CondorVersion: 24.0.1 2024-10-01 BuildID: 1 $";
  CondorPlatform = "$CondorPlatform: aarch64_Ubuntu22 $";
  HTCondorCEVersion = "24.0.1";
  OSG_Resource = "EXAMPLE-CE2"; OSG_HOSTED_CE = false
]

[
  Machine = "noname.example.org"; MyType = "Scheduler"
]
