# host/audit.nix
#
# A machine's audit: the kernel's audit system on from boot and locked, with the NixOS STIG's rules (Anduril NixOS STIG
# V1R3: V-268080, V-268091 to V-268100, V-268103 to V-268106, V-268110, V-268119, V-268148, V-268163 to V-268167), and
# auditd keeping its records on the machine, where Polar's end effector reads them as evidence.
#
# Availability is the overriding concern (the maintainer, 2026-12-21: a machine fights through an incident, never rolls
# over), which V-268105 and V-268106 allow: a full or failing audit disk is said to the system's log, and the end
# effector reports it, never a halt; and the kernel's failure mode is printk, never panic. A machine boots a new image
# rather than switching, so its rules are locked (enabled 2) until it starts again.
#
# The rules on a person's actions apply to logged-in people (auid >= 1000): a machine with no login records them only if
# someone gets on. execve is recorded only where a program runs with raised privilege, as the STIG asks, never every
# command.
{ ... }:
let
  # Both architectures, as each rule asks.
  both = rule: [ "-a always,exit -F arch=b32 ${rule}" "-a always,exit -F arch=b64 ${rule}" ];
  person = "-F auid>=1000 -F auid!=unset";
in
{
  boot.kernelParams = [ "audit=1" "audit_backlog_limit=8192" ];

  security.audit = {
    enable = "lock";
    backlogLimit = 8192;
    failureMode = "printk";
    rules =
      both "-S execve -C uid!=euid -F euid=0 -k execpriv"
      ++ both "-S execve -C gid!=egid -F egid=0 -k execpriv"
      ++ both "-S mount ${person} -k privileged-mount"
      ++ both "-S rename,unlink,rmdir,renameat,unlinkat ${person} -k delete"
      ++ both "-S init_module,finit_module,delete_module ${person} -k module_chng"
      ++ both "-S open,creat,truncate,ftruncate,openat,open_by_handle_at -F exit=-EACCES ${person} -F key=access"
      ++ both "-S open,creat,truncate,ftruncate,openat,open_by_handle_at -F exit=-EPERM ${person} -F key=access"
      ++ both "-S chown,fchown,lchown,fchownat ${person} -F key=perm_mod"
      ++ both "-S chmod,fchmod,fchmodat ${person} -k perm_mod"
      ++ both "-S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr ${person} -k perm_mod"
      ++ both "-S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr -F auid=0 -k perm_mod"
      ++ [
        "-a always,exit -F path=/run/current-system/sw/bin/usermod -F perm=x ${person} -k privileged-usermod"
        "-a always,exit -F path=/run/current-system/sw/bin/chage -F perm=x ${person} -k privileged-chage"
        "-a always,exit -F path=/run/current-system/sw/bin/chcon -F perm=x ${person} -k perm_mod"
        "-w /var/cron/tabs/ -p wa -k services"
        "-w /var/cron/cron.allow -p wa -k services"
        "-w /var/cron/cron.deny -p wa -k services"
        "-w /var/log/lastlog -p wa -k logins"
        "-w /etc/sudoers -p wa -k identity"
        "-w /etc/passwd -p wa -k identity"
        "-w /etc/shadow -p wa -k identity"
        "-w /etc/gshadow -p wa -k identity"
        "-w /etc/group -p wa -k identity"
        "-w /etc/security/opasswd -p wa -k identity"
        "--loginuid-immutable"
      ];
  };

  # A watch fails where its directory does not exist, and one failed rule fails them all (found by tests/host-image.nix,
  # 2026-12-21: "Error sending add rule data request (No such file or directory)"). A machine runs no cron and keeps no
  # password history, so the directories the STIG watches there (cron's, and /etc/security for opasswd) are made,
  # empty: whoever adds a table or a password there is recorded. The rules load once they are.
  systemd.tmpfiles.rules = [
    "d /var/cron 0755 root root -"
    "d /var/cron/tabs 0700 root root -"
    "d /etc/security 0755 root root -"
  ];
  systemd.services.audit-rules-nixos = {
    after = [ "systemd-tmpfiles-setup.service" ];
    wants = [ "systemd-tmpfiles-setup.service" ];
  };

  security.auditd = {
    enable = true;
    settings = {
      log_group = "root";
      space_left = "25%";
      space_left_action = "syslog";
      admin_space_left = "10%";
      admin_space_left_action = "syslog";
      disk_full_action = "SYSLOG";
      disk_error_action = "SYSLOG";
    };
  };
}
