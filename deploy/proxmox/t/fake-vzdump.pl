#!/usr/bin/perl
# SPDX-License-Identifier: Apache-2.0
#
# Calls the Lodestore provider in the order vzdump does for one container, so
# the provider and the agent can be tested off a Proxmox VE node:
#
#   fake-vzdump.pl {vmid} --storage S --mode M --remove 0 [--protected 0]
#
# The scenario is a JSON file named by $ENV{LODESTORE_FAKE_VZDUMP} with the keys
# dir, config, excludes, mode, sources, guest_uid, fail_after_data, pause (seconds
# to wait after the open), term_file (created when SIGTERM arrives) and
# check_released (fail when the parent still holds a descriptor into dir after the
# data, which would keep vzdump from unmounting and deleting its snapshot).
#
# A scenario with the key qemu runs the calls vzdump makes for a virtual machine:
# devices and volumes (both keyed by the names PVE uses, such as drive-scsi0 and
# drive-tpmstate0-backup), log_lines (printed before backup_vm), fail_after_data
# and success. A scenario key argv_log names a file that gets the arguments, one per
# line, and pause_after_cleanup a FIFO: once backup_cleanup has answered OK the script
# prints "cleanup returned ok" and waits for a line in it. A volume gets its bitmap-mode from the answer to the query (use is
# reuse, new is new, a device left out is none) and, unless the volume sets it,
# its bitmap-name from the storage (snapshot-access:{storeid}).

use strict;
use warnings;

use Cwd ();
use JSON::PP;
use POSIX ();

use PVE::BackupProvider::Plugin::Lodestore;

$| = 1;

my @args = @ARGV;
my $vmid = shift @args;
die "usage: fake-vzdump.pl vmid [options]\n" if !defined($vmid) || $vmid !~ /^(\d+)\z/;
$vmid = $1;
my %opt;
while (my $name = shift @args) {
    die "unknown argument '$name'\n" if $name !~ /^--(storage|mode|remove|protected|fleecing)\z/;
    $opt{$1} = shift @args;
}

my $scenario_file = $ENV{LODESTORE_FAKE_VZDUMP} // die "LODESTORE_FAKE_VZDUMP is not set\n";
open(my $fh, '<', $scenario_file) or die "cannot read $scenario_file: $!\n";
my $scenario = JSON::PP->new->utf8->decode(do { local $/; <$fh> });
close($fh);

if (defined(my $argv_log = $scenario->{argv_log})) {
    ($argv_log) = $argv_log =~ m{^(/.*)\z}s;
    open(my $log, '>', $argv_log) or die "cannot write $argv_log: $!\n";
    print $log "$_\n" for @ARGV;
    close($log);
}

if (defined(my $term_file = $scenario->{term_file})) {
    ($term_file) = $term_file =~ m{^(/.*)\z}s;
    $SIG{TERM} = sub {
        if (open(my $marker, '>', $term_file)) {
            close($marker);
        }
        POSIX::_exit(143);
    };
}

my $start_time = 1732600000;
my $mode = $scenario->{mode} // $opt{mode} // 'snapshot';
my $info = {
    directory => $scenario->{dir},
    sources => $scenario->{sources} // ['./'],
    'backup-user-id' => 100000,
};
$info->{'guest-uid'} = $scenario->{guest_uid} if defined($scenario->{guest_uid});

my $provider = PVE::BackupProvider::Plugin::Lodestore->new(
    'PVE::Storage::Custom::LodestorePlugin', {}, $opt{storage} // 'lodestore', sub { print "INFO: $_[1]\n" });

sub run_qemu {
    my ($provider, $vmid, $start_time, $storeid) = @_;
    my $qemu = $scenario->{qemu};
    $provider->job_init($start_time);
    $provider->backup_init($vmid, 'qemu', $start_time);
    print "INFO: backup mode: $mode\n";
    $provider->backup_get_mechanism($vmid, 'qemu');
    my $modes = $provider->backup_vm_query_incremental($vmid, $qemu->{devices} // {});
    print "INFO: modes: ", join(' ', map { "$_=$modes->{$_}" } sort keys %$modes), "\n";
    sleep($scenario->{pause}) if $scenario->{pause};
    print "$_\n" for @{ $qemu->{log_lines} // [] };

    my %volumes;
    for my $device (keys %{ $qemu->{volumes} // {} }) {
        my %volume = %{ $qemu->{volumes}->{$device} };
        my $answer = $modes->{$device} // '';
        my $bitmap = $answer eq 'use' ? 'reuse' : $answer eq 'new' ? 'new' : 'none';
        $volume{'bitmap-mode'} //= $bitmap;
        $volume{'bitmap-name'} = "snapshot-access:$storeid"
            if !exists($volume{'bitmap-name'}) && $volume{'bitmap-mode'} ne 'none';
        $volumes{$device} = \%volume;
    }
    my $error;
    my $failed = eval {
        $provider->backup_vm($vmid, $scenario->{config}, \%volumes, { 'firewall-config' => $qemu->{firewall} });
        1;
    } ? 0 : 1;
    $error = $@ if $failed;
    $error = "failure injected after the data" if !$failed && ($qemu->{fail_after_data} || (exists($qemu->{success}) && !$qemu->{success}));
    my $stats = $provider->backup_cleanup($vmid, 'qemu', $error ? 0 : 1, { error => $error });
    if (!$error && defined(my $fifo = $scenario->{pause_after_cleanup})) {
        ($fifo) = $fifo =~ m{^(/.*)\z}s;
        print "INFO: cleanup returned ok\n";
        open(my $in, '<', $fifo) or die "cannot read $fifo: $!\n";
        my $line = <$in>;
        close($in);
    }
    die "$error\n" if $error;
    return $stats->{stats}->{'archive-size'};
}

my $size;
my $ok = eval {
    if ($scenario->{qemu}) {
        $size = run_qemu($provider, $vmid, $start_time, $opt{storage} // 'lodestore');
        return 1;
    }
    $provider->job_init($start_time);
    $provider->backup_init($vmid, 'lxc', $start_time);
    print "INFO: backup mode: $mode\n";
    $provider->backup_get_mechanism($vmid, 'lxc');
    $provider->backup_container_prepare($vmid, $info);
    sleep($scenario->{pause}) if $scenario->{pause};

    # vzdump runs backup_container in a forked child, and the provider must not fork there.
    my $pid = fork() // die "fork failed: $!\n";
    if (!$pid) {
        my $status = eval {
            $provider->backup_container($vmid, $scenario->{config}, $scenario->{excludes} // [], $info);
            1;
        } ? 0 : 1;
        print STDERR "ERROR: $@" if $status;
        POSIX::_exit($status);
    }
    waitpid($pid, 0);
    my $child_failed = $? != 0;

    my $error;
    $error = "backup_container failed" if $child_failed;
    if (!$error && $scenario->{check_released}) {
        my $dir = Cwd::realpath($scenario->{dir});
        my $fds = '/proc/' . getppid() . '/fd';
        opendir(my $dh, $fds) or die "cannot list $fds: $!\n";
        for my $fd (readdir($dh)) {
            my $target = readlink("$fds/$fd") // next;
            if ($target eq $dir || index($target, "$dir/") == 0) {
                $error = "the agent still holds $target after the data";
                last;
            }
        }
        closedir($dh);
    }
    $error = "failure injected after the data" if !$child_failed && $scenario->{fail_after_data};
    my $stats = $provider->backup_cleanup($vmid, 'lxc', $error ? 0 : 1, { error => $error });
    $size = $stats->{stats}->{'archive-size'};
    die "$error\n" if $error;
    1;
};
my $error = $@;
eval { $provider->job_cleanup() };

if (!$ok) {
    print STDERR "ERROR: Backup job failed - $error";
    exit 255;
}
print "INFO: archive-size: $size\n";
exit 0;
